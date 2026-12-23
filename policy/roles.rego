package main

roles := data.roles if data.roles

roles := [] if not data.roles

roles_with_workload := [role | some role in roles; role.workload]

workload_object(kind, name) := resource if {
	some resource in workloads
	resource.kind == kind
	resource.metadata.name == name
}

workload_container(resource) := all_containers(resource)[0]

deny contains msg if {
	some role in roles_with_workload
	not workload_object(role.workload.kind, role.name)
	msg := sprintf("role %s declares a %s workload with no matching object", [role.name, role.workload.kind])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object(role.workload.kind, role.name)
	image := workload_container(resource).image
	image_repository(image) != sprintf("%s%s", [limnopulse_registry, role.workload.image])
	msg := sprintf("role %s must run image %s%s, found %s", [role.name, limnopulse_registry, role.workload.image, image])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object(role.workload.kind, role.name)
	command := object.get(workload_container(resource), "command", [])
	command != role.workload.command
	msg := sprintf("role %s must run command %v, found %v", [role.name, role.workload.command, command])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object("Deployment", role.name)
	role.workload.healthcheck
	probe := object.get(object.get(workload_container(resource), "livenessProbe", {}), "exec", {})
	probe.command != role.workload.healthcheck
	msg := sprintf("role %s liveness probe must run %v", [role.name, role.workload.healthcheck])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object("Deployment", role.name)
	role.workload.healthcheck
	not object.get(workload_container(resource), "livenessProbe", {}).exec
	msg := sprintf("role %s liveness probe must be an exec probe running %v", [role.name, role.workload.healthcheck])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object("CronJob", role.name)
	resource.spec.schedule != role.workload.schedule
	msg := sprintf("role %s must schedule %v, found %v", [role.name, role.workload.schedule, resource.spec.schedule])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object("CronJob", role.name)
	deadline := object.get(resource.spec.jobTemplate.spec, "activeDeadlineSeconds", 0)
	deadline != role.workload.active_deadline_seconds
	msg := sprintf("role %s must set activeDeadlineSeconds %v, found %v", [role.name, role.workload.active_deadline_seconds, deadline])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object("Deployment", role.name)
	strategy := object.get(resource.spec, "strategy", {})
	object.get(strategy, "type", "RollingUpdate") != role.workload.strategy
	msg := sprintf("role %s must use strategy %v", [role.name, role.workload.strategy])
}

deny contains msg if {
	some role in roles_with_workload
	resource := workload_object(role.workload.kind, role.name)
	grace := object.get(pod_spec(resource), "terminationGracePeriodSeconds", 30)
	grace < role.workload.termination_grace_seconds
	msg := sprintf("role %s needs terminationGracePeriodSeconds >= %v, found %v", [role.name, role.workload.termination_grace_seconds, grace])
}

credentials_projection(resource) := [projection |
	some volume in object.get(pod_spec(resource), "volumes", [])
	volume.name == "credentials"
	secret := object.get(volume, "secret", {})
	projection := {
		"secretName": object.get(secret, "secretName", ""),
		"items": {{"key": object.get(item, "key", ""), "path": object.get(item, "path", "")} |
			some item in object.get(secret, "items", [])
		},
	}
]

deny contains msg if {
	some role in roles_with_workload
	role.name in go_roles
	count(object.get(role, "credentials", [])) > 0
	resource := workload_object(role.workload.kind, role.name)
	expected := [{
		"secretName": sprintf("%s-credentials", [role.name]),
		"items": {{"key": name, "path": name} | some name in role.credentials},
	}]
	found := credentials_projection(resource)
	found != expected
	msg := sprintf("role %s must project credentials %v, found %v", [role.name, expected, found])
}
