package main

objects := [entry.contents | some entry in input; entry.contents.kind != "Kustomization"]

kustomizations := [entry.contents | some entry in input; entry.contents.kind == "Kustomization"]

pod_spec(resource) := resource.spec.template.spec if resource.kind in {"Deployment", "StatefulSet"}

pod_spec(resource) := resource.spec.jobTemplate.spec.template.spec if resource.kind == "CronJob"

workloads := [resource | some resource in objects; pod_spec(resource)]

all_containers(resource) := array.concat(
	object.get(pod_spec(resource), "containers", []),
	object.get(pod_spec(resource), "initContainers", []),
)

limnopulse_registry := "ghcr.io/viniclus/limnopulse/"

limnopulse_image_names := {"api", "frontend", "ingress", "python-workers", "go-workers"}

promoted_tag_pattern := `^main-[0-9a-f]{40}$`

image_digest_free(image) := split(image, "@")[0]

image_last_segment(image) := parts[count(parts) - 1] if {
	parts := split(image_digest_free(image), "/")
}

image_tag(image) := split(image_last_segment(image), ":")[1] if contains(image_last_segment(image), ":")

image_has_digest(image) if contains(image, "@sha256:")

is_limnopulse_image(image) if startswith(image, limnopulse_registry)

limnopulse_tags := {image_tag(container.image) |
	some resource in workloads
	some container in all_containers(resource)
	is_limnopulse_image(container.image)
}

digest_pattern := `^sha256:[0-9a-f]{64}$`

tag_only_exception_tag := "main-dffad4181037bab6490ab846a210f838dddcb466"

tag_only_exception_name := "ghcr.io/viniclus/limnopulse/go-workers"

image_repository(image) := concat("/", array.concat(array.slice(parts, 0, count(parts) - 1), [split(parts[count(parts) - 1], ":")[0]])) if {
	parts := split(image_digest_free(image), "/")
}

image_digest(image) := split(image, "@")[1] if image_has_digest(image)

overlay_digests[sprintf("%s", [image.name])] := image.digest if {
	some kustomization in kustomizations
	some image in object.get(kustomization, "images", [])
	image.digest
}

tag_only_exception(image) if {
	image_repository(image) == tag_only_exception_name
	image_tag(image) == tag_only_exception_tag
}

overlay_tag_only_exception(image) if {
	image.name == tag_only_exception_name
	image.newTag == tag_only_exception_tag
}
