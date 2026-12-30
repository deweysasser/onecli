-- Network access control: org and machine network policies and site entries.

-- CreateTable
CREATE TABLE "org_network_policies" (
    "organization_id" TEXT NOT NULL,
    "mode" TEXT NOT NULL DEFAULT 'all',
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "org_network_policies_pkey" PRIMARY KEY ("organization_id"),
    CONSTRAINT "org_network_policies_mode_check" CHECK ("mode" IN ('all', 'none'))
);

-- CreateTable
CREATE TABLE "machine_network_policies" (
    "identity_id" TEXT NOT NULL,
    "organization_id" TEXT NOT NULL,
    "mode" TEXT NOT NULL DEFAULT 'inherit',
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "machine_network_policies_pkey" PRIMARY KEY ("identity_id"),
    CONSTRAINT "machine_network_policies_mode_check" CHECK ("mode" IN ('all', 'none', 'inherit'))
);

-- CreateTable
CREATE TABLE "network_site_entries" (
    "id" TEXT NOT NULL,
    "organization_id" TEXT NOT NULL,
    "identity_id" TEXT,
    "pattern" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "action" TEXT NOT NULL,
    "note" TEXT,
    "created_by_user_id" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "network_site_entries_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "network_site_entries_kind_check" CHECK ("kind" IN ('host', 'suffix', 'ip', 'cidr')),
    CONSTRAINT "network_site_entries_action_check" CHECK ("action" IN ('allow', 'remove'))
);

-- CreateIndex
CREATE INDEX "machine_network_policies_organization_id_idx" ON "machine_network_policies"("organization_id");

-- CreateIndex
CREATE INDEX "network_site_entries_organization_id_identity_id_idx" ON "network_site_entries"("organization_id", "identity_id");

-- CreateIndex
CREATE INDEX "network_site_entries_identity_id_idx" ON "network_site_entries"("identity_id");

-- A pattern is unique per level: once for the organization, once per machine.
CREATE UNIQUE INDEX "network_site_entries_org_pattern_key" ON "network_site_entries"("organization_id", "pattern") WHERE "identity_id" IS NULL;
CREATE UNIQUE INDEX "network_site_entries_machine_pattern_key" ON "network_site_entries"("identity_id", "pattern") WHERE "identity_id" IS NOT NULL;

-- AddForeignKey
ALTER TABLE "org_network_policies" ADD CONSTRAINT "org_network_policies_organization_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "machine_network_policies" ADD CONSTRAINT "machine_network_policies_identity_id_fkey" FOREIGN KEY ("identity_id") REFERENCES "identities"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "network_site_entries" ADD CONSTRAINT "network_site_entries_organization_id_fkey" FOREIGN KEY ("organization_id") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "network_site_entries" ADD CONSTRAINT "network_site_entries_identity_id_fkey" FOREIGN KEY ("identity_id") REFERENCES "identities"("id") ON DELETE CASCADE ON UPDATE CASCADE;
