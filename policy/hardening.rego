package main

container_label(resource, container) := sprintf("%s/%s container %s", [resource.kind, resource.metadata.name, container.name])

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not container.securityContext.runAsNonRoot == true
	msg := sprintf("%s must set securityContext.runAsNonRoot: true", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	container.securityContext.runAsUser == 0
	msg := sprintf("%s must not run as uid 0", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not container.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("%s must set securityContext.allowPrivilegeEscalation: false", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not container.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("%s must set securityContext.readOnlyRootFilesystem: true", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not "ALL" in object.get(object.get(object.get(container, "securityContext", {}), "capabilities", {}), "drop", [])
	msg := sprintf("%s must drop ALL capabilities", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	count(object.get(object.get(object.get(container, "securityContext", {}), "capabilities", {}), "add", [])) > 0
	msg := sprintf("%s must not add capabilities", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	container.securityContext.privileged == true
	msg := sprintf("%s must not be privileged", [container_label(resource, container)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not container.securityContext.seccompProfile.type == "RuntimeDefault"
	msg := sprintf("%s must set securityContext.seccompProfile.type: RuntimeDefault", [container_label(resource, container)])
}

token_consumers := {"worker-monitor"}

deny contains msg if {
	some resource in workloads
	pod := pod_spec(resource)
	not resource.metadata.name in token_consumers
	not pod.automountServiceAccountToken == false
	msg := sprintf("%s/%s must set automountServiceAccountToken: false", [resource.kind, resource.metadata.name])
}

deny contains msg if {
	some resource in workloads
	pod := pod_spec(resource)
	resource.metadata.name in token_consumers
	not pod.serviceAccountName == resource.metadata.name
	msg := sprintf("%s/%s must run as the service account of the same name", [resource.kind, resource.metadata.name])
}

deny contains msg if {
	some resource in workloads
	pod := pod_spec(resource)
	some flag in ["hostNetwork", "hostPID", "hostIPC"]
	pod[flag] == true
	msg := sprintf("%s/%s must not set %s", [resource.kind, resource.metadata.name, flag])
}

deny contains msg if {
	some resource in workloads
	some volume in object.get(pod_spec(resource), "volumes", [])
	volume.hostPath
	msg := sprintf("%s/%s must not mount hostPath volume %s", [resource.kind, resource.metadata.name, volume.name])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	some kind in ["requests", "limits"]
	some quantity in ["cpu", "memory"]
	not container.resources[kind][quantity]
	msg := sprintf("%s must set resources.%s.%s", [container_label(resource, container), kind, quantity])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not container.image
	msg := sprintf("%s must set an image", [container_label(resource, container)])
}
