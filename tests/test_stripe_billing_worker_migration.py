from pathlib import Path


def test_stripe_worker_migration_uses_dedicated_non_bypass_role():
    migration = Path("migrations/20261205_008_billing_worker_rls.sql").read_text()
    assert "CREATE ROLE sf_billing_worker NOLOGIN NOBYPASSRLS" in migration
    assert "ALTER ROLE sf_billing_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS" in migration
    executable_sql = "\n".join(line for line in migration.splitlines() if not line.lstrip().startswith("--"))
    assert "BYPASSRLS" not in executable_sql.replace("NOBYPASSRLS", "")
    assert "TO sf_billing_worker" in migration
    assert "TO sf_tenant_runtime" not in migration


def test_stripe_worker_policies_are_provider_scoped_for_every_billing_table():
    migration = Path("migrations/20261205_008_billing_worker_rls.sql").read_text()
    for table in (
        "sf_tenant_billing_accounts",
        "sf_tenant_subscriptions",
        "sf_billing_invoices",
        "sf_billing_webhook_receipts",
    ):
        assert f"ON public.{table} FOR SELECT TO sf_billing_worker" in migration
        assert f"ON public.{table} FOR INSERT TO sf_billing_worker" in migration or table == "sf_tenant_billing_accounts"
        assert f"ON public.{table} FOR UPDATE TO sf_billing_worker" in migration
    assert migration.count("USING (provider_code = 'stripe')") == 8
    assert migration.count("WITH CHECK (provider_code = 'stripe')") == 7


def test_stripe_worker_has_no_delete_or_truncate_privileges():
    migration = Path("migrations/20261205_008_billing_worker_rls.sql").read_text().upper()
    assert "GRANT DELETE" not in migration
    assert "GRANT TRUNCATE" not in migration
