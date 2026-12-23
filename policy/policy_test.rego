package main

no_violations if count(deny) == 0

test_good_fixture_passes if {
	no_violations with input as good_input with data.roles as good_roles
}

test_good_fixture_passes_without_roles_data if {
	no_violations with input as good_input
}

test_missing_run_as_non_root_denied if {
	input_ := with_document(redis_index, redis_without("securityContext/runAsNonRoot"))
	count(deny) > 0 with input as input_
}

test_run_as_root_user_denied if {
	input_ := with_document(redis_index, redis_with({"securityContext": {"runAsUser": 0}}))
	some message in deny with input as input_
	contains(message, "uid 0")
}

test_privilege_escalation_denied if {
	input_ := with_document(redis_index, redis_with({"securityContext": {"allowPrivilegeEscalation": true}}))
	some message in deny with input as input_
	contains(message, "allowPrivilegeEscalation")
}

test_writable_root_filesystem_denied if {
	input_ := with_document(redis_index, redis_with({"securityContext": {"readOnlyRootFilesystem": false}}))
	some message in deny with input as input_
	contains(message, "readOnlyRootFilesystem")
}

test_capabilities_not_dropped_denied if {
	input_ := with_document(redis_index, redis_without("securityContext/capabilities"))
	some message in deny with input as input_
	contains(message, "drop ALL")
}

test_added_capability_denied if {
	input_ := with_document(redis_index, redis_with({"securityContext": {"capabilities": {"add": ["SETUID"]}}}))
	some message in deny with input as input_
	contains(message, "add capabilities")
}

test_privileged_denied if {
	input_ := with_document(redis_index, redis_with({"securityContext": {"privileged": true}}))
	some message in deny with input as input_
	contains(message, "privileged")
}

test_missing_seccomp_denied if {
	input_ := with_document(redis_index, redis_without("securityContext/seccompProfile"))
	some message in deny with input as input_
	contains(message, "seccompProfile")
}

test_missing_limits_denied if {
	input_ := with_document(redis_index, redis_without("resources/limits/memory"))
	some message in deny with input as input_
	contains(message, "resources.limits.memory")
}

test_missing_requests_denied if {
	input_ := with_document(redis_index, redis_without("resources/requests"))
	some message in deny with input as input_
	contains(message, "resources.requests.cpu")
}

test_automounted_token_denied if {
	document := json.patch(redis, [{"op": "replace", "path": "/spec/template/spec/automountServiceAccountToken", "value": true}])
	some message in deny with input as with_document(redis_index, document)
	contains(message, "automountServiceAccountToken")
}

test_host_network_denied if {
	document := json.patch(redis, [{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true}])
	some message in deny with input as with_document(redis_index, document)
	contains(message, "hostNetwork")
}

test_host_path_volume_denied if {
	document := json.patch(redis, [{"op": "add", "path": "/spec/template/spec/volumes", "value": [{"name": "data", "hostPath": {"path": "/data"}}]}])
	some message in deny with input as with_document(redis_index, document)
	contains(message, "hostPath")
}

test_latest_tag_denied if {
	input_ := with_document(redis_index, redis_with({"image": "redis:latest"}))
	some message in deny with input as input_
	contains(message, "latest")
}

test_untagged_image_denied if {
	input_ := with_document(redis_index, redis_with({"image": "redis"}))
	some message in deny with input as input_
	contains(message, "tag or a digest")
}

test_third_party_tag_without_digest_denied if {
	input_ := with_document(redis_index, redis_with({"image": "redis:7-alpine"}))
	some message in deny with input as input_
	contains(message, "pinned by digest")
}

test_limnopulse_image_with_mutable_tag_denied if {
	document := make_deployment("api", make_container("api", "ghcr.io/viniclus/limnopulse/api:main", ["x"]), 30, "RollingUpdate")
	some message in deny with input as with_document(redis_index, document)
	contains(message, "main-<40 hex>")
}

test_limnopulse_image_without_tag_denied if {
	document := make_deployment("api", make_container("api", "ghcr.io/viniclus/limnopulse/api", ["x"]), 30, "RollingUpdate")
	some message in deny with input as with_document(redis_index, document)
	contains(message, "main-<40 hex>")
}

test_mixed_rendered_tags_denied if {
	document := make_deployment("api", make_container("api", sprintf("ghcr.io/viniclus/limnopulse/api:main-%s", [other_sha]), ["x"]), 30, "RollingUpdate")
	some message in deny with input as with_document(redis_index, document)
	contains(message, "share one tag")
}

test_overlay_mixed_tags_denied if {
	images := array.concat(overlay_images(sprintf("main-%s", [sha])), [])
	mixed := json.patch(images, [{"op": "replace", "path": "/0/newTag", "value": sprintf("main-%s", [other_sha])}])
	some message in deny with input as with_document(overlay_index, make_overlay(mixed))
	contains(message, "share one newTag")
}

test_overlay_missing_image_denied if {
	images := array.slice(overlay_images(sprintf("main-%s", [sha])), 0, 3)
	some message in deny with input as with_document(overlay_index, make_overlay(images))
	contains(message, "exactly")
}

test_overlay_extra_image_denied if {
	extra := {"name": "ghcr.io/viniclus/limnopulse/workers", "newTag": sprintf("main-%s", [sha])}
	images := array.concat(overlay_images(sprintf("main-%s", [sha])), [extra])
	some message in deny with input as with_document(overlay_index, make_overlay(images))
	contains(message, "exactly")
}

test_overlay_non_promoted_tag_denied if {
	some message in deny with input as with_document(overlay_index, make_overlay(overlay_images("latest")))
	contains(message, "main-<40 hex>")
}

test_overlay_short_sha_denied if {
	some message in deny with input as with_document(overlay_index, make_overlay(overlay_images("main-0123456")))
	contains(message, "main-<40 hex>")
}

test_nodeport_service_denied if {
	some message in deny with input as with_document(influxdb_service_index, make_service("influxdb", "NodePort"))
	contains(message, "ClusterIP")
}

test_ingress_to_redis_denied if {
	some message in deny with input as with_document(ingress_index, make_ingress("limnopulse.com", "redis"))
	contains(message, "redis")
}

test_influxdb_on_other_host_denied if {
	some message in deny with input as with_document(ingress_index, make_ingress("limnopulse.com", "influxdb"))
	contains(message, "only influx.limnopulse.com")
}

test_influxdb_on_influx_host_allowed if {
	no_violations with input as with_document(ingress_index, make_ingress("influx.limnopulse.com", "influxdb"))
}

test_missing_default_deny_denied if {
	some message in deny with input as without_document(0)
	contains(message, "default-deny")
}

test_default_deny_ingress_only_denied if {
	partial := json.patch(default_deny, [{"op": "replace", "path": "/spec/policyTypes", "value": ["Ingress"]}])
	some message in deny with input as with_document(0, partial)
	contains(message, "default-deny")
}

test_role_without_object_denied if {
	some message in deny with input as without_document(aws_iot_provisioning_index) with data.roles as good_roles
	contains(message, "no matching object")
}

test_role_wrong_image_denied if {
	document := make_deployment("telemetry-ingest", object.union(
		make_container("telemetry-ingest", go_image, ["python", "-m", "limnopulse_workers.telemetry_ingest"]),
		{"livenessProbe": {"exec": {"command": ["python", "-m", "limnopulse_workers.telemetry_ingest", "healthcheck"]}}},
	), 90, "Recreate")
	some message in deny with input as with_document(telemetry_ingest_index, document) with data.roles as good_roles
	contains(message, "must run image")
}

test_role_wrong_command_denied if {
	document := make_cronjob("alert-evaluator", make_container("alert-evaluator", go_image, ["/bin/sh"]), 30, "* * * * *", 50)
	some message in deny with input as with_document(alert_evaluator_index, document) with data.roles as good_roles
	contains(message, "must run command")
}

test_role_wrong_schedule_denied if {
	document := make_cronjob("alert-evaluator", make_container("alert-evaluator", go_image, ["/usr/local/bin/alert-evaluator"]), 30, "*/5 * * * *", 50)
	some message in deny with input as with_document(alert_evaluator_index, document) with data.roles as good_roles
	contains(message, "must schedule")
}

test_role_wrong_deadline_denied if {
	document := make_cronjob("alert-evaluator", make_container("alert-evaluator", go_image, ["/usr/local/bin/alert-evaluator"]), 30, "* * * * *", 55)
	some message in deny with input as with_document(alert_evaluator_index, document) with data.roles as good_roles
	contains(message, "activeDeadlineSeconds")
}

test_role_wrong_strategy_denied if {
	document := make_deployment("telemetry-ingest", object.union(
		make_container("telemetry-ingest", python_image, ["python", "-m", "limnopulse_workers.telemetry_ingest"]),
		{"livenessProbe": {"exec": {"command": ["python", "-m", "limnopulse_workers.telemetry_ingest", "healthcheck"]}}},
	), 90, "RollingUpdate")
	some message in deny with input as with_document(telemetry_ingest_index, document) with data.roles as good_roles
	contains(message, "must use strategy")
}

test_role_wrong_healthcheck_denied if {
	document := make_deployment("aws-iot-provisioning", object.union(
		make_container("aws-iot-provisioning", python_image, ["python", "-m", "limnopulse_workers.aws_iot_provisioning"]),
		{"livenessProbe": {"exec": {"command": ["true"]}}},
	), 90, "Recreate")
	some message in deny with input as with_document(aws_iot_provisioning_index, document) with data.roles as good_roles
	contains(message, "liveness probe")
}

test_role_missing_exec_healthcheck_denied if {
	document := make_deployment("aws-iot-provisioning", make_container("aws-iot-provisioning", python_image, ["python", "-m", "limnopulse_workers.aws_iot_provisioning"]), 90, "Recreate")
	some message in deny with input as with_document(aws_iot_provisioning_index, document) with data.roles as good_roles
	contains(message, "exec probe")
}

test_grace_below_role_budget_denied if {
	document := make_deployment("telemetry-ingest", object.union(
		make_container("telemetry-ingest", python_image, ["python", "-m", "limnopulse_workers.telemetry_ingest"]),
		{"livenessProbe": {"exec": {"command": ["python", "-m", "limnopulse_workers.telemetry_ingest", "healthcheck"]}}},
	), 30, "Recreate")
	some message in deny with input as with_document(telemetry_ingest_index, document) with data.roles as good_roles
	contains(message, "terminationGracePeriodSeconds")
}

test_role_without_workload_is_ignored if {
	roles := [{"name": "limnopulse-admin"}, {"name": "unrelated", "rollback": {"epoch": 1, "floor": 0}}]
	no_violations with input as good_input with data.roles as roles
}

test_worker_monitor_requires_its_service_account if {
	monitor := make_cronjob("worker-monitor", make_container("worker-monitor", go_image, ["/usr/local/bin/worker-monitor"]), 30, "* * * * *", 50)
	patched := json.patch(monitor, [{"op": "add", "path": "/spec/jobTemplate/spec/template/spec/automountServiceAccountToken", "value": true}])
	some message in deny with input as with_document(alert_evaluator_index, patched)
	contains(message, "service account")
}

test_worker_monitor_with_service_account_allowed if {
	monitor := make_cronjob("worker-monitor", make_container("worker-monitor", go_image, ["/usr/local/bin/worker-monitor"]), 30, "* * * * *", 50)
	patched := json.patch(monitor, [
		{"op": "replace", "path": "/spec/jobTemplate/spec/template/spec/automountServiceAccountToken", "value": true},
		{"op": "add", "path": "/spec/jobTemplate/spec/template/spec/serviceAccountName", "value": "worker-monitor"},
		{"op": "add", "path": "/spec/suspend", "value": true},
	])
	no_violations with input as with_document(alert_evaluator_index, patched)
}

test_unpinned_limnopulse_image_denied if {
	document := make_deployment("api", make_container("api", sprintf("ghcr.io/viniclus/limnopulse/api:main-%s", [sha]), ["x"]), 30, "RollingUpdate")
	some message in deny with input as with_document(redis_index, document)
	contains(message, "pinned by digest")
}

test_go_workers_without_digest_denied if {
	document := make_deployment("worker", make_container("worker", "ghcr.io/viniclus/limnopulse/go-workers:main-dffad4181037bab6490ab846a210f838dddcb466", ["x"]), 30, "RollingUpdate")
	some message in deny with input as with_document(redis_index, document)
	contains(message, "pinned by digest")
}

test_overlay_go_workers_without_digest_denied if {
	images := [entry |
		some image in overlay_images(sprintf("main-%s", [sha]))
		entry := strip_go_workers_digest(image)
	]
	some message in deny with input as wrap([default_deny, make_overlay(images)])
	contains(message, "must set a sha256 digest")
}

strip_go_workers_digest(image) := object.remove(image, ["digest"]) if image.name == "ghcr.io/viniclus/limnopulse/go-workers"

strip_go_workers_digest(image) := image if image.name != "ghcr.io/viniclus/limnopulse/go-workers"

test_rendered_digest_differing_from_overlay_denied if {
	other := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	document := make_deployment("api", make_container("api", sprintf("ghcr.io/viniclus/limnopulse/api:main-%s@%s", [sha, other]), ["x"]), 30, "RollingUpdate")
	some message in deny with input as with_document(redis_index, document)
	contains(message, "does not match the overlay digest")
}

test_overlay_without_digest_denied if {
	images := overlay_images_without_digest(sprintf("main-%s", [sha]))
	some message in deny with input as with_document(overlay_index, make_overlay(images))
	contains(message, "sha256 digest")
}

test_overlay_malformed_digest_denied if {
	images := overlay_images_with_digest(sprintf("main-%s", [sha]), "sha256:1111")
	some message in deny with input as with_document(overlay_index, make_overlay(images))
	contains(message, "sha256 digest")
}

test_overlay_new_name_denied if {
	images := json.patch(overlay_images(sprintf("main-%s", [sha])), [{"op": "add", "path": "/0/newName", "value": "evil.example/api"}])
	some message in deny with input as with_document(overlay_index, make_overlay(images))
	contains(message, "newName")
}

test_overlay_new_name_equal_to_name_allowed if {
	images := overlay_images_with_identity_new_name(sprintf("main-%s", [sha]))
	no_violations with input as with_document(overlay_index, make_overlay(images))
}

test_external_secret_on_build_path_denied if {
	document := external_secret("api-env", "/limnopulse/cloud/build/")
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "must find under exactly /limnopulse/cloud/api/env/")
}

test_external_secret_on_bootstrap_path_denied if {
	document := external_secret("api-env", "/limnopulse/cloud/bootstrap/")
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "must find under exactly")
}

test_external_secret_on_another_workloads_path_denied if {
	document := external_secret("api-env", "/limnopulse/cloud/ingress/env/")
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "must find under exactly")
}

test_external_secret_without_trailing_slash_denied if {
	document := external_secret("api-env", "/limnopulse/cloud/api/env")
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "must find under exactly")
}

test_external_secret_credentials_path_allowed if {
	document := external_secret("notification-relay-credentials", "/limnopulse/cloud/notification-relay/credentials/")
	no_violations with input as with_document(external_secret_index, document)
}

test_external_secret_on_the_old_store_denied if {
	document := json.patch(external_secret("api-env", "/limnopulse/cloud/api/env/"), [{"op": "replace", "path": "/spec/secretStoreRef/name", "value": "aws-ssm"}])
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "aws-ssm-runtime")
}

test_external_secret_with_remote_reference_denied if {
	document := json.patch(external_secret("api-env", "/limnopulse/cloud/api/env/"), [{"op": "add", "path": "/spec/data", "value": [{"secretKey": "x", "remoteRef": {"key": "/limnopulse/cloud/build/GHCR_TOKEN"}}]}])
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "data remote references")
}

test_external_secret_with_foreign_name_denied if {
	document := external_secret("signer", "/limnopulse/cloud/build/")
	some message in deny with input as with_document(external_secret_index, document)
	contains(message, "must be named")
}

some_message_contains(messages, fragment) if {
	some message in messages
	contains(message, fragment)
}

test_enabled_go_cronjob_without_secrets_denied if {
	some message in deny with input as with_document(alert_evaluator_index, enabled_alert_evaluator)
	contains(message, "alert-evaluator-env")
}

test_enabled_go_cronjob_without_credentials_denied if {
	documents := array.concat(wrap([enabled_alert_evaluator]), wrap([external_secret("alert-evaluator-env", "/limnopulse/cloud/alert-evaluator/env/")]))
	some message in deny with input as array.concat(without_document(alert_evaluator_index), documents)
	contains(message, "alert-evaluator-credentials")
}

test_enabled_go_cronjob_with_both_secrets_allowed if {
	documents := wrap([
		enabled_alert_evaluator,
		external_secret("alert-evaluator-env", "/limnopulse/cloud/alert-evaluator/env/"),
		external_secret("alert-evaluator-credentials", "/limnopulse/cloud/alert-evaluator/credentials/"),
	])
	no_violations with input as array.concat(without_document(alert_evaluator_index), documents)
}

test_suspended_go_cronjob_may_omit_secrets if {
	no_violations with input as with_document(alert_evaluator_index, suspended_alert_evaluator)
}

test_alert_evaluator_command_with_run_allowed if {
	roles := [{"name": "alert-evaluator", "workload": {
		"kind": "CronJob",
		"image": "go-workers",
		"command": ["/usr/local/bin/alert-evaluator", "run"],
		"schedule": "* * * * *",
		"active_deadline_seconds": 50,
		"termination_grace_seconds": 30,
		"strategy": "RollingUpdate",
	}}]
	document := make_cronjob("alert-evaluator", make_container("alert-evaluator", go_image, ["/usr/local/bin/alert-evaluator", "run"]), 30, "* * * * *", 50)
	suspended := json.patch(document, [{"op": "add", "path": "/spec/suspend", "value": true}])
	no_violations with input as with_document(alert_evaluator_index, suspended) with data.roles as roles
}

test_alert_evaluator_command_without_run_denied if {
	roles := [{"name": "alert-evaluator", "workload": {
		"kind": "CronJob",
		"image": "go-workers",
		"command": ["/usr/local/bin/alert-evaluator", "run"],
		"schedule": "* * * * *",
		"active_deadline_seconds": 50,
		"termination_grace_seconds": 30,
		"strategy": "RollingUpdate",
	}}]
	some message in deny with input as with_document(alert_evaluator_index, alert_evaluator) with data.roles as roles
	contains(message, "must run command")
}

test_five_image_overlay_with_stream_workload_passes if {
	no_violations with input as wrap(stream_documents) with data.roles as stream_roles
}

test_four_image_overlay_still_passes if {
	no_violations with input as good_input
}

test_stream_workload_without_overlay_pin_denied if {
	documents := array.concat(
		array.slice(stream_documents, 0, 2),
		[make_overlay(overlay_images(sprintf("main-%s", [sha])))],
	)
	some message in deny with input as wrap(documents)
	contains(message, "telemetry-stream")
}

test_five_image_overlay_missing_core_image_denied if {
	images := array.slice(five_overlay_images(sprintf("main-%s", [sha])), 1, 5)
	some message in deny with input as wrap([default_deny, make_overlay(images)])
	contains(message, "exactly")
}

test_five_image_overlay_mixed_tags_denied if {
	images := json.patch(five_overlay_images(sprintf("main-%s", [sha])), [{"op": "replace", "path": "/4/newTag", "value": sprintf("main-%s", [other_sha])}])
	some message in deny with input as wrap([default_deny, make_overlay(images)])
	contains(message, "share one newTag")
}

test_stream_role_wrong_image_denied if {
	documents := json.patch(stream_documents, [{"op": "replace", "path": "/1", "value": stream_deployment(python_image, 60, "Recreate")}])
	some message in deny with input as wrap(documents) with data.roles as stream_roles
	contains(message, "must run image")
}

test_stream_role_wrong_strategy_denied if {
	documents := json.patch(stream_documents, [{"op": "replace", "path": "/1", "value": stream_deployment(stream_image, 60, "RollingUpdate")}])
	some message in deny with input as wrap(documents) with data.roles as stream_roles
	contains(message, "must use strategy")
}

test_stream_role_grace_below_budget_denied if {
	documents := json.patch(stream_documents, [{"op": "replace", "path": "/1", "value": stream_deployment(stream_image, 30, "Recreate")}])
	some message in deny with input as wrap(documents) with data.roles as stream_roles
	contains(message, "terminationGracePeriodSeconds")
}

relay_roles := [{"name": "notification-relay", "credentials": ["aws-access-key-id", "novu-secret-key"], "workload": {
	"kind": "CronJob",
	"image": "go-workers",
	"command": ["/usr/local/bin/notification-relay"],
	"schedule": "* * * * *",
	"active_deadline_seconds": 50,
	"termination_grace_seconds": 30,
	"strategy": "RollingUpdate",
}}]

relay_items := [
	{"key": "aws-access-key-id", "path": "aws-access-key-id"},
	{"key": "novu-secret-key", "path": "novu-secret-key"},
]

relay_volume(secret_name, items) := {"name": "credentials", "secret": {"secretName": secret_name, "items": items}}

relay_input(volumes) := with_document(alert_evaluator_index, json.patch(
	make_cronjob("notification-relay", make_container("notification-relay", go_image, ["/usr/local/bin/notification-relay"]), 30, "* * * * *", 50),
	[
		{"op": "add", "path": "/spec/suspend", "value": true},
		{"op": "add", "path": "/spec/jobTemplate/spec/template/spec/volumes", "value": volumes},
	],
))

credentials_denied(volumes) if {
	some message in deny with input as relay_input(volumes) with data.roles as relay_roles
	contains(message, "role notification-relay must project credentials")
}

test_role_credentials_projection_allowed if {
	no_violations with input as relay_input([relay_volume("notification-relay-credentials", relay_items)]) with data.roles as relay_roles
}

test_role_credentials_missing_item_denied if {
	credentials_denied([relay_volume("notification-relay-credentials", array.slice(relay_items, 0, 1))])
}

test_role_credentials_extra_item_denied if {
	items := array.concat(relay_items, [{"key": "redis-password", "path": "redis-password"}])
	credentials_denied([relay_volume("notification-relay-credentials", items)])
}

test_role_credentials_renamed_path_denied if {
	items := json.patch(relay_items, [{"op": "replace", "path": "/1/path", "value": "novu-key"}])
	credentials_denied([relay_volume("notification-relay-credentials", items)])
}

test_role_credentials_wrong_secret_name_denied if {
	credentials_denied([relay_volume("alert-evaluator-credentials", relay_items)])
}

test_role_credentials_missing_volume_denied if {
	credentials_denied([])
}
