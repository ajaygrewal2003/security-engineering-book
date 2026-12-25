# OPA / conftest version of three of tfscan.py's rules (Rego v1 syntax, OPA >= 1.0).
#   conftest test --policy policy/ vulnerable/plan.json
#   opa eval -d policy/ -i vulnerable/plan.json 'data.terraform.deny'
package terraform

import rego.v1

resources contains r if {
	some r in input.planned_values.root_module.resources
}

# --- IAM: Action "*" on Resource "*"
deny contains msg if {
	some r in resources
	r.type in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"}
	doc := json.unmarshal(r.values.policy)
	some st in as_array(doc.Statement)
	st.Effect == "Allow"
	"*" in as_array(st.Action)
	"*" in as_array(st.Resource)
	msg := sprintf("IAM_WILDCARD_ADMIN: %s allows Action * on Resource *", [r.address])
}

# --- S3: bucket policy with Principal "*" and no condition
deny contains msg if {
	some r in resources
	r.type == "aws_s3_bucket_policy"
	doc := json.unmarshal(r.values.policy)
	some st in as_array(doc.Statement)
	st.Effect == "Allow"
	public_principal(st.Principal)
	not st.Condition
	msg := sprintf("S3_PUBLIC_POLICY: %s grants Principal * without a condition", [r.address])
}

# --- EC2: IMDSv1
deny contains msg if {
	some r in resources
	r.type == "aws_instance"
	r.values.metadata_options[0].http_tokens != "required"
	msg := sprintf("EC2_IMDSV1_ENABLED: %s", [r.address])
}

public_principal(p) if p == "*"

public_principal(p) if "*" in as_array(p.AWS)

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)
