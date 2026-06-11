#!/usr/bin/env python3
"""GAIA Shield — Basic integration test."""

import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

print("=" * 60)
print("🧪 GAIA Shield Integration Test")
print("=" * 60)

# ── 1. Vault ──
print("\n📦 Testing Vault...")
from vault import initialize_vault, set_credential, get_credential, list_services, delete_credential

initialize_vault()
set_credential("test_service", "test_key", "test_value")
val = get_credential("test_service", "test_key")
assert val == "test_value", f"Expected 'test_value', got '{val}'"
assert "test_service" in list_services()
print("  ✅ Vault: encrypt/decrypt/store/retrieve")

# ── 2. Vault delete ──
delete_credential("test_service", "test_key")
assert get_credential("test_service", "test_key") is None
assert "test_service" not in list_services()
print("  ✅ Vault: delete + cleanup")

# ── 3. Access Control ──
print("\n🔐 Testing Access Control...")
from auth import engine as auth

# GAIA always gets access
result = auth.check("gaia", "github", "admin", "127.0.0.1")
assert result.allowed, f"GAIA should have access: {result.reason}"
print("  ✅ GAIA bypass works")

# Samba (admin) gets access
result = auth.check("samba", "github", "write", "127.0.0.1")
assert result.allowed, f"Samba should have access: {result.reason}"
print("  ✅ Admin access works")

# Dylan (developer) on GitHub works
result = auth.check("dylan", "github", "read", "127.0.0.1")
assert result.allowed, f"Dylan should have GitHub read: {result.reason}"
print("  ✅ Developer access works")

# Dylan (developer) on Stripe blocked
result = auth.check("dylan", "stripe", "read", "127.0.0.1")
assert not result.allowed, f"Dylan should be blocked from Stripe: {result.reason}"
print(f"  ✅ Developer blocked from Stripe: {result.reason}")

# Viewer read on GitHub works
result = auth.check("tonio", "github", "read", "127.0.0.1")
assert result.allowed, f"Tonio should have read access: {result.reason}"
print("  ✅ Viewer read access works")

# Viewer write blocked
result = auth.check("tonio", "github", "write", "127.0.0.1")
assert not result.allowed, f"Tonio should be blocked from write: {result.reason}"
print(f"  ✅ Viewer write blocked: {result.reason}")

# Unknown user blocked
result = auth.check("random_hacker", "github", "read", "127.0.0.1")
assert not result.allowed
print(f"  ✅ Unknown user blocked: {result.reason}")

# ── 4. Rate Limiting ──
print("\n⏱️  Testing Rate Limiting...")
# Fire 31 requests in a tight loop (viewer limit is 30)
blocked = False
for i in range(35):
    result = auth.check("tonio", "github", "read", "127.0.0.1")
    if not result.allowed and result.rate_limited:
        blocked = True
        break
assert blocked, "Rate limiting should have kicked in"
print("  ✅ Rate limiting works (viewer: 30/min)")

# ── 5. Audit Trail ──
print("\n📝 Testing Audit Trail...")
from audit import audit as audit_trail

for i in range(5):
    audit_trail.log(user_id="test_gaia", service="github", action="test", 
                    params={"iter": i}, result="ok", ip="127.0.0.1")

rows = audit_trail.query(user_id="test_gaia", limit=10)
assert len(rows) >= 5, f"Expected >=5 rows, got {len(rows)}"
print(f"  ✅ Audit log: {len(rows)} entries found")

# Stats
stats = audit_trail.stats(hours=1)
assert stats["total"] >= 5
print(f"  ✅ Audit stats: {stats['total']} total, {stats['errors']} errors")

# ── 6. Alerts ──
print("\n🚨 Testing Alerts...")
from alerts import alerts as alert_engine, AlertLevel

alert_engine.info("Test", "Info alert")
alert_engine.warn("Test", "Warning alert")
alert_engine.critical("Test", "Critical alert")

recent = alert_engine.get_recent(limit=3)
assert len(recent) >= 3
print(f"  ✅ Alerts: {len(recent)} recent alerts")

criticals = alert_engine.get_recent(limit=10, level="CRITICAL")
assert len(criticals) >= 1
print("  ✅ Alert filtering by level works")

# ── 7. Rules ──
print("\n👥 Testing Rules...")
rules = auth.list_rules()
assert "roles" in rules
assert "users" in rules
assert "samba" in rules["users"]
print(f"  ✅ Rules: {len(rules['users'])} users, {len(rules['roles'])} roles defined")

# ── Summary ──
print("\n" + "=" * 60)
print("🎉 ALL TESTS PASSED — GAIA Shield is operational!")
print("=" * 60)
print("\n  Vault:       ✅ Encrypt/Decrypt/Store/Retrieve")
print("  Access:      ✅ GAIA bypass, Roles, Block unknown")
print("  Rate Limit:  ✅ 30/min enforced")
print("  Audit:       ✅ Log + Query + Stats")
print("  Alerts:      ✅ Fire + Filter")
print("  Rules:       ✅ Config loaded")
print("\n  Next: Start the server: python server.py")
