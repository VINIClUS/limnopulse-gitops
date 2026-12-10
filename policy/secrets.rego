package main

runtime_store := {"kind": "ClusterSecretStore", "name": "aws-ssm-runtime"}

external_secrets := [resource | some resource in objects; resource.kind == "ExternalSecret"]

secret_path_prefix := "/limnopulse/cloud/"

expected_find_path(name) := sprintf("%s%s/env/", [secret_path_prefix, trim_suffix(name, "-env")]) if endswith(name, "-env")

expected_find_path(name) := sprintf("%s%s/credentials/", [secret_path_prefix, trim_suffix(name, "-credentials")]) if endswith(name, "-credentials")

deny contains msg if {
	some secret in external_secrets
	secret.spec.secretStoreRef != runtime_store
	msg := sprintf("ExternalSecret %s must use ClusterSecretStore aws-ssm-runtime", [secret.metadata.name])
}

deny contains msg if {
	some secret in external_secrets
	not expected_find_path(secret.metadata.name)
	msg := sprintf("ExternalSecret %s must be named <workload>-env or <role>-credentials", [secret.metadata.name])
}

deny contains msg if {
	some secret in external_secrets
	expected := expected_find_path(secret.metadata.name)
	count(object.get(secret.spec, "dataFrom", [])) != 1
	msg := sprintf("ExternalSecret %s must have exactly one dataFrom entry for %s", [secret.metadata.name, expected])
}

deny contains msg if {
	some secret in external_secrets
	expected_find_path(secret.metadata.name)
	count(object.get(secret.spec, "data", [])) > 0
	msg := sprintf("ExternalSecret %s must not use data remote references", [secret.metadata.name])
}

deny contains msg if {
	some secret in external_secrets
	expected := expected_find_path(secret.metadata.name)
	some entry in object.get(secret.spec, "dataFrom", [])
	not entry.find.path == expected
	msg := sprintf("ExternalSecret %s must find under exactly %s", [secret.metadata.name, expected])
}

deny contains msg if {
	some secret in external_secrets
	expected_find_path(secret.metadata.name)
	some entry in object.get(secret.spec, "dataFrom", [])
	entry.extract
	msg := sprintf("ExternalSecret %s must not extract single keys", [secret.metadata.name])
}

deny contains msg if {
	some secret in external_secrets
	not secret.spec.target.name == secret.metadata.name
	msg := sprintf("ExternalSecret %s must target the Secret of the same name", [secret.metadata.name])
}

go_roles := {"alert-evaluator", "notification-relay", "worker-monitor", "email-worker", "ses-feedback-worker", "telegram-worker"}

external_secret_names := {secret.metadata.name | some secret in external_secrets}

enabled_go_roles contains resource.metadata.name if {
	some resource in workloads
	resource.metadata.name in go_roles
	resource.kind == "CronJob"
	not resource.spec.suspend == true
}

enabled_go_roles contains resource.metadata.name if {
	some resource in workloads
	resource.metadata.name in go_roles
	resource.kind == "Deployment"
	object.get(resource.spec, "replicas", 1) > 0
}

deny contains msg if {
	some role in enabled_go_roles
	some suffix in ["env", "credentials"]
	name := sprintf("%s-%s", [role, suffix])
	not name in external_secret_names
	msg := sprintf("enabled role %s needs the ExternalSecret %s", [role, name])
}
