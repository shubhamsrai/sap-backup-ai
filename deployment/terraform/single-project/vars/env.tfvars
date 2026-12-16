# Template variables file — copy to vars/customer-<name>.tfvars and populate per customer.
# Never commit customer-specific project IDs, VPCs, SIDs, or emails into source control.
# See vars/env.tfvars.example and deployment/README.md for full instructions.

project_name                    = "sap-hana-backup-agent"
project_id                      = "YOUR_GCP_PROJECT_ID"
region                          = "YOUR_GCP_REGION"
sap_vpc_network                 = "YOUR_EXISTING_SAP_VPC"
zero_ssh_egress_subnetwork      = "YOUR_EXISTING_SAP_SUBNET"
zero_ssh_egress_cidr            = ""
sap_hana_vm_network_tag         = "sap-hana"
hana_sids                       = ["prd"]
hana_vm_service_account         = "YOUR_HANA_VM_SERVICE_ACCOUNT"
dashboard_iap_expected_audience = ""
dashboard_operator_emails       = ["sap-ops-admin@your-company.com"]
enable_vpc_firewall_hardening   = true
