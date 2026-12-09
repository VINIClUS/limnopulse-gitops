package main

sha := "0123456789abcdef0123456789abcdef01234567"

other_sha := "89abcdef0123456789abcdef0123456789abcdef"

go_image := sprintf("ghcr.io/viniclus/limnopulse/go-workers:main-%s", [sha])

python_image := sprintf("ghcr.io/viniclus/limnopulse/python-workers:main-%s", [sha])

api_image := sprintf("ghcr.io/viniclus/limnopulse/api:main-%s", [sha])

redis_image := "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe"

good_security_context := {
	"runAsNonRoot": true,
	"runAsUser": 65532,
	"allowPrivilegeEscalation": false,
	"readOnlyRootFilesystem": true,
	"capabilities": {"drop": ["ALL"]},
	"seccompProfile": {"type": "RuntimeDefault"},
}

good_resources := {
	"requests": {"cpu": "10m", "memory": "64Mi"},
	"limits": {"cpu": "100m", "memory": "64Mi"},
}

make_container(name, image, command) := {
	"name": name,
	"image": image,
	"command": command,
	"securityContext": good_security_context,
	"resources": good_resources,
}

make_pod(container, grace) := {
	"automountServiceAccountToken": false,
	"terminationGracePeriodSeconds": grace,
	"containers": [container],
}

make_deployment(name, container, grace, strategy) := {
	"kind": "Deployment",
	"metadata": {"name": name},
	"spec": {
		"strategy": {"type": strategy},
		"template": {"spec": make_pod(container, grace)},
	},
}

make_cronjob(name, container, grace, schedule, deadline) := {
	"kind": "CronJob",
	"metadata": {"name": name},
	"spec": {
		"schedule": schedule,
		"jobTemplate": {"spec": {
			"activeDeadlineSeconds": deadline,
			"template": {"spec": make_pod(container, grace)},
		}},
	},
}

make_service(name, type) := {
	"kind": "Service",
	"metadata": {"name": name},
	"spec": {"type": type},
}

make_ingress(host, service) := {
	"kind": "Ingress",
	"metadata": {"name": "edge"},
	"spec": {"rules": [{
		"host": host,
		"http": {"paths": [{"path": "/", "backend": {"service": {"name": service}}}]},
	}]},
}

default_deny := {
	"kind": "NetworkPolicy",
	"metadata": {"name": "default-deny"},
	"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
}

overlay_images(tag) := [{"name": sprintf("ghcr.io/viniclus/limnopulse/%s", [name]), "newTag": tag} |
	some name in ["api", "frontend", "ingress", "python-workers", "go-workers"]
]

make_overlay(images) := {"kind": "Kustomization", "images": images}

wrap(documents) := [{"path": "rendered.yaml", "contents": document} | some document in documents]

alert_evaluator := make_cronjob(
	"alert-evaluator",
	make_container("alert-evaluator", go_image, ["/usr/local/bin/alert-evaluator"]),
	30,
	"* * * * *",
	50,
)

email_worker := make_deployment(
	"email-worker",
	object.union(
		make_container("email-worker", go_image, ["/usr/local/bin/email-worker"]),
		{"livenessProbe": {"exec": {"command": ["/usr/local/bin/email-worker", "healthcheck"]}}},
	),
	60,
	"RollingUpdate",
)

telemetry_ingest := make_deployment(
	"telemetry-ingest",
	object.union(
		make_container("telemetry-ingest", python_image, ["python", "-m", "limnopulse_workers.telemetry_ingest"]),
		{"livenessProbe": {"exec": {"command": ["python", "-m", "limnopulse_workers.telemetry_ingest", "healthcheck"]}}},
	),
	90,
	"Recreate",
)

redis := make_deployment("redis", make_container("redis", redis_image, ["redis-server"]), 30, "Recreate")

good_documents := [
	default_deny,
	alert_evaluator,
	email_worker,
	telemetry_ingest,
	redis,
	make_service("redis", "ClusterIP"),
	make_service("influxdb", "ClusterIP"),
	make_service("api", "ClusterIP"),
	make_ingress("limnopulse.com", "api"),
	make_overlay(overlay_images(sprintf("main-%s", [sha]))),
]

good_input := wrap(good_documents)

good_roles := [
	{"name": "alert-evaluator", "workload": {
		"kind": "CronJob",
		"image": "go-workers",
		"command": ["/usr/local/bin/alert-evaluator"],
		"schedule": "* * * * *",
		"active_deadline_seconds": 50,
		"termination_grace_seconds": 30,
		"strategy": "RollingUpdate",
	}},
	{"name": "email-worker", "workload": {
		"kind": "Deployment",
		"image": "go-workers",
		"command": ["/usr/local/bin/email-worker"],
		"healthcheck": ["/usr/local/bin/email-worker", "healthcheck"],
		"termination_grace_seconds": 60,
		"strategy": "RollingUpdate",
	}},
	{"name": "telemetry-ingest", "workload": {
		"kind": "Deployment",
		"image": "python-workers",
		"command": ["python", "-m", "limnopulse_workers.telemetry_ingest"],
		"healthcheck": ["python", "-m", "limnopulse_workers.telemetry_ingest", "healthcheck"],
		"termination_grace_seconds": 90,
		"strategy": "Recreate",
	}},
	{"name": "limnopulse-admin"},
]

replace_document(index, document) := array.concat(
	array.concat(array.slice(good_documents, 0, index), [document]),
	array.slice(good_documents, index + 1, count(good_documents)),
)

with_document(index, document) := wrap(replace_document(index, document))

without_document(index) := wrap(array.concat(
	array.slice(good_documents, 0, index),
	array.slice(good_documents, index + 1, count(good_documents)),
))

alert_evaluator_index := 1

email_worker_index := 2

telemetry_ingest_index := 3

redis_index := 4

influxdb_service_index := 6

ingress_index := 8

overlay_index := 9

redis_with(patch) := make_deployment("redis", object.union(make_container("redis", redis_image, ["redis-server"]), patch), 30, "Recreate")

redis_without(path) := make_deployment("redis", json.remove(make_container("redis", redis_image, ["redis-server"]), [path]), 30, "Recreate")
