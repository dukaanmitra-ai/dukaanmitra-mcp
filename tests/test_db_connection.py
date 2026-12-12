"""
Regression tests for SQLite WAL mode configuration and explicit connection closing
in mcp_server.get_db().
"""

import base64
import gc
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from fastapi import HTTPException

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import mcp_server

TEST_SECRET = "test-db-connection-secret-2026"


def _make_context(
    uid: str = "user_owner_1",
    role: str = "owner",
    tenant_id: str = "tenant_1",
    human_approved: bool = True,
) -> mcp_server.VerifiedMcpContext:
    return mcp_server.VerifiedMcpContext(
        uid=uid,
        role=role,
        tenant_id=tenant_id,
        human_approved=human_approved,
    )


def _make_signed_context(
    uid: str = "user_owner_1",
    role: str = "owner",
    tenant_id: str = "tenant_1",
    human_approved: bool = True,
    secret: str = TEST_SECRET,
) -> tuple[str, str]:
    payload = {
        "uid": uid,
        "role": role,
        "tenant_id": tenant_id,
        "human_approved": human_approved,
        "exp": int(time.time()) + 300,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), encoded.encode("utf-8"), hashlib.sha256).hexdigest()
    return encoded, sig


def _init_test_db(db_path: str, num_products: int = 20):
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE businesses (
            id TEXT PRIMARY KEY,
            name TEXT
        );
        CREATE TABLE products (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            name TEXT,
            sku TEXT,
            quantity INTEGER,
            reorder_level INTEGER,
            cost_price REAL,
            selling_price REAL
        );
        CREATE TABLE purchase_orders (
            id TEXT PRIMARY KEY,
            business_id TEXT,
            supplier_name TEXT,
            items_json TEXT,
            total_amount REAL,
            status TEXT,
            created_by TEXT,
            created_at TEXT
        );
        CREATE TABLE audit_log (
            id TEXT,
            business_id TEXT,
            actor_id TEXT,
            action TEXT,
            entity_type TEXT,
            entity_id TEXT,
            details_json TEXT,
            created_at TEXT
        );
        """
    )
    conn.execute("INSERT INTO businesses (id, name) VALUES ('tenant_1', 'Test Kirana')")
    conn.executemany(
        "INSERT INTO products VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (f"prod_{i}", "tenant_1", f"Item {i}", f"SKU-{i:03d}", 10, 5, 50.0, 60.0)
            for i in range(num_products)
        ],
    )
    conn.executemany(
        "INSERT INTO purchase_orders VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (f"po_{i}", "tenant_1", "Supplier A", "[]", 1000.0, "draft", "creator_user", "2026-01-01T00:00:00Z")
            for i in range(40)
        ],
    )
    conn.commit()
    conn.close()


def _count_open_db_fds(db_path: str) -> int:
    real_db = os.path.realpath(db_path)
    targets = {real_db, real_db + "-wal", real_db + "-shm"}
    count = 0
    for entry in os.listdir("/proc/self/fd"):
        try:
            if os.path.realpath(os.path.join("/proc/self/fd", entry)) in targets:
                count += 1
        except OSError:
            pass
    return count


def _count_live_sqlite_connections() -> int:
    return sum(1 for obj in gc.get_objects() if isinstance(obj, sqlite3.Connection))


class TestGetDbWalAndConnectionLifecycle(unittest.TestCase):
    def setUp(self):
        self._orig_db_path = mcp_server.DB_PATH
        self._orig_secret_mod = mcp_server.MCP_GATEWAY_SECRET
        self._orig_secret_env = os.environ.get("MCP_GATEWAY_SECRET")
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmpdir.name, "test_dukaan.db")
        _init_test_db(self.db_path)
        mcp_server.DB_PATH = self.db_path
        mcp_server.MCP_GATEWAY_SECRET = TEST_SECRET
        os.environ["MCP_GATEWAY_SECRET"] = TEST_SECRET
        mcp_server._RATE_BUCKETS.clear()

    def tearDown(self):
        mcp_server.DB_PATH = self._orig_db_path
        mcp_server.MCP_GATEWAY_SECRET = self._orig_secret_mod
        if self._orig_secret_env is None:
            os.environ.pop("MCP_GATEWAY_SECRET", None)
        else:
            os.environ["MCP_GATEWAY_SECRET"] = self._orig_secret_env
        mcp_server._RATE_BUCKETS.clear()
        self._tmpdir.cleanup()

    def test_connection_closed_on_normal_exit(self):
        with mcp_server.get_db() as conn:
            row = conn.execute("SELECT 1").fetchone()
            self.assertEqual(row[0], 1)

        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    def test_uncommitted_write_commits_on_normal_exit(self):
        with mcp_server.get_db() as conn:
            conn.execute("INSERT INTO businesses (id, name) VALUES ('tenant_commit', 'Committed Shop')")

        with mcp_server.get_db() as conn:
            row = conn.execute("SELECT name FROM businesses WHERE id='tenant_commit'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["name"], "Committed Shop")

    def test_uncommitted_write_rolls_back_and_closes_on_exception(self):
        leaked_conn = None
        with self.assertRaises(RuntimeError):
            with mcp_server.get_db() as conn:
                leaked_conn = conn
                conn.execute("INSERT INTO businesses (id, name) VALUES ('tenant_rollback', 'Should Rollback')")
                raise RuntimeError("simulated failure")

        # Connection must be closed even after an exception.
        with self.assertRaises(sqlite3.ProgrammingError):
            leaked_conn.execute("SELECT 1")

        # Uncommitted write must have been rolled back.
        with mcp_server.get_db() as conn:
            row = conn.execute("SELECT id FROM businesses WHERE id='tenant_rollback'").fetchone()
            self.assertIsNone(row)

    def test_pragmas_and_one_time_wal_initialization(self):
        with mcp_server.get_db() as conn:
            journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            foreign_keys = conn.execute("PRAGMA foreign_keys").fetchone()[0]
            busy_timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            synchronous = conn.execute("PRAGMA synchronous").fetchone()[0]

        self.assertEqual(journal_mode.lower(), "wal")
        self.assertEqual(foreign_keys, 1)
        self.assertEqual(busy_timeout, 5000)
        self.assertEqual(synchronous, 1)  # 1 == NORMAL

        # Verify PRAGMA journal_mode=WAL is skipped on subsequent calls for the same resolved DB_PATH.
        executed_sql = []
        real_connect = sqlite3.connect

        class TracingConnection(sqlite3.Connection):
            def execute(self, sql, *args, **kwargs):
                executed_sql.append(sql)
                return super().execute(sql, *args, **kwargs)

        with mock.patch("mcp_server.sqlite3.connect", side_effect=lambda *a, **kw: real_connect(*a, factory=TracingConnection, **kw)):
            with mcp_server.get_db() as conn:
                conn.execute("SELECT 1")

        self.assertNotIn("PRAGMA journal_mode=WAL", executed_sql)
        self.assertIn("PRAGMA foreign_keys=ON", executed_sql)
        self.assertIn("PRAGMA busy_timeout=5000", executed_sql)
        self.assertIn("PRAGMA synchronous=NORMAL", executed_sql)

    def test_200_calls_with_gc_disabled_leak_zero_fds_and_connections(self):
        ctx = _make_context()
        encoded_ctx, sig = _make_signed_context()
        gc.collect()
        gc.disable()
        try:
            for _ in range(200):
                mcp_server._RATE_BUCKETS.clear()
                res = mcp_server.execute_mcp_tool("get_inventory_summary", {}, context=ctx)
                self.assertEqual(res["total_products"], 20)
            self.assertEqual(_count_open_db_fds(self.db_path), 0)
            self.assertEqual(_count_live_sqlite_connections(), 0)

            for _ in range(200):
                mcp_server._RATE_BUCKETS.clear()
                req = mcp_server.McpToolCallRequest(
                    tool_name="get_inventory_summary",
                    arguments={},
                )
                res = mcp_server.call_mcp_tool(
                    req,
                    x_mcp_context=encoded_ctx,
                    x_mcp_signature=sig,
                    idempotency_key=None,
                )
                self.assertNotIn("isError", res)
            self.assertEqual(_count_open_db_fds(self.db_path), 0)
            self.assertEqual(_count_live_sqlite_connections(), 0)
        finally:
            gc.enable()
            gc.collect()

    def test_security_policy_exception_closes_connection_without_leak(self):
        bad_ctx = _make_context(tenant_id="nonexistent")
        bad_encoded, bad_sig = _make_signed_context(tenant_id="nonexistent")
        gc.collect()
        gc.disable()
        try:
            for _ in range(25):
                mcp_server._RATE_BUCKETS.clear()
                with self.assertRaises(mcp_server.SecurityPolicyException):
                    mcp_server.execute_mcp_tool("get_inventory_summary", {}, context=bad_ctx)

                mcp_server._RATE_BUCKETS.clear()
                req = mcp_server.McpToolCallRequest(
                    tool_name="get_inventory_summary",
                    arguments={},
                )
                with self.assertRaises(HTTPException) as exc_ctx:
                    mcp_server.call_mcp_tool(
                        req,
                        x_mcp_context=bad_encoded,
                        x_mcp_signature=bad_sig,
                        idempotency_key=None,
                    )
                self.assertEqual(exc_ctx.exception.status_code, 403)
                self.assertTrue(exc_ctx.exception.detail.get("isError"))
                del exc_ctx

            self.assertEqual(_count_open_db_fds(self.db_path), 0)
            self.assertEqual(_count_live_sqlite_connections(), 0)
        finally:
            gc.enable()
            gc.collect()

    def test_concurrent_mixed_reads_and_writes_leave_zero_open_fds(self):
        ops = [("read", i) for i in range(40)] + [("write", i) for i in range(40)]

        def worker(op):
            kind, idx = op
            ctx = _make_context(uid=f"worker_{kind}_{idx}", role="owner", tenant_id="tenant_1", human_approved=True)
            if kind == "read":
                res = mcp_server.execute_mcp_tool("get_inventory_summary", {}, context=ctx)
                return res["total_products"] == 20
            res = mcp_server.execute_mcp_tool(
                "approve_purchase_order",
                {
                    "order_id": f"po_{idx}",
                    "action": "approve",
                },
                context=ctx,
            )
            return res.get("success") is True

        gc.collect()
        gc.disable()
        try:
            with ThreadPoolExecutor(max_workers=8) as executor:
                outcomes = list(executor.map(worker, ops))
            self.assertTrue(all(outcomes))
            self.assertEqual(_count_open_db_fds(self.db_path), 0)
            self.assertEqual(_count_live_sqlite_connections(), 0)
        finally:
            gc.enable()
            gc.collect()

    def test_call_mcp_tool_core_brain_path_closes_connection_on_success_and_error(self):
        import types

        captured_conns = []
        encoded_ctx, sig = _make_signed_context(human_approved=True)

        def fake_parse(conn, tenant_id, voice_text):
            captured_conns.append(conn)
            if voice_text == "FAIL":
                conn.execute("INSERT INTO businesses (id, name) VALUES ('tenant_cb_fail', 'Fail')")
                raise RuntimeError("parser error")
            conn.execute("INSERT INTO businesses (id, name) VALUES ('tenant_cb_ok', 'OK')")
            return {"reply": "Recorded"}

        fake_core_brain = types.SimpleNamespace(
            VoiceBookkeepingParser=types.SimpleNamespace(parse_speech_command=fake_parse)
        )

        gc.collect()
        gc.disable()
        try:
            with mock.patch.dict(sys.modules, {"core_brain": fake_core_brain}):
                ok_resp = mcp_server.call_mcp_tool(
                    mcp_server.McpToolCallRequest(
                        tool_name="record_voice_transaction",
                        arguments={"voice_text": "OK"},
                    ),
                    x_mcp_context=encoded_ctx,
                    x_mcp_signature=sig,
                    idempotency_key=None,
                )
                self.assertNotIn("isError", ok_resp)

                with self.assertRaises(HTTPException) as exc_ctx:
                    mcp_server.call_mcp_tool(
                        mcp_server.McpToolCallRequest(
                            tool_name="record_voice_transaction",
                            arguments={"voice_text": "FAIL"},
                        ),
                        x_mcp_context=encoded_ctx,
                        x_mcp_signature=sig,
                        idempotency_key=None,
                    )
                self.assertEqual(exc_ctx.exception.status_code, 500)
                self.assertTrue(exc_ctx.exception.detail.get("isError"))
                del exc_ctx

            self.assertEqual(len(captured_conns), 2)
            while captured_conns:
                c = captured_conns.pop()
                with self.assertRaises(sqlite3.ProgrammingError):
                    c.execute("SELECT 1")
                del c

            self.assertEqual(_count_open_db_fds(self.db_path), 0)
            self.assertEqual(_count_live_sqlite_connections(), 0)
        finally:
            gc.enable()
            gc.collect()

        with mcp_server.get_db() as conn:
            self.assertIsNotNone(conn.execute("SELECT id FROM businesses WHERE id='tenant_cb_ok'").fetchone())
            self.assertIsNone(conn.execute("SELECT id FROM businesses WHERE id='tenant_cb_fail'").fetchone())


if __name__ == "__main__":
    unittest.main()
