package main

internal_only_services := {"redis", "influxdb", "influxdb-headless"}

influx_host := "influx.limnopulse.com"

services := [resource | some resource in objects; resource.kind == "Service"]

ingresses := [resource | some resource in objects; resource.kind == "Ingress"]

deny contains msg if {
	some service in services
	not object.get(service.spec, "type", "ClusterIP") == "ClusterIP"
	msg := sprintf("Service %s must be ClusterIP", [service.metadata.name])
}

deny contains msg if {
	some service in services
	service.metadata.name in internal_only_services
	some key in ["externalIPs", "loadBalancerIP", "externalName"]
	service.spec[key]
	msg := sprintf("Service %s must not set %s", [service.metadata.name, key])
}

deny contains msg if {
	some ingress in ingresses
	some rule in ingress.spec.rules
	some path in rule.http.paths
	path.backend.service.name == "redis"
	msg := sprintf("Ingress %s must not route to redis", [ingress.metadata.name])
}

deny contains msg if {
	some ingress in ingresses
	some rule in ingress.spec.rules
	some path in rule.http.paths
	path.backend.service.name in {"influxdb", "influxdb-headless"}
	not rule.host == influx_host
	msg := sprintf("Ingress %s routes influxdb on host %s, only %s may", [ingress.metadata.name, object.get(rule, "host", ""), influx_host])
}

deny contains msg if {
	some ingress in ingresses
	object.get(ingress.spec, "defaultBackend", null) != null
	msg := sprintf("Ingress %s must not set a defaultBackend", [ingress.metadata.name])
}

default_deny_policies := [resource |
	some resource in objects
	resource.kind == "NetworkPolicy"
	count(resource.spec.podSelector) == 0
	{"Ingress", "Egress"} == {type | some type in resource.spec.policyTypes}
	not resource.spec.ingress
	not resource.spec.egress
]

deny contains msg if {
	count(objects) > 0
	count(default_deny_policies) == 0
	msg := "the namespace needs a default-deny NetworkPolicy for Ingress and Egress"
}
