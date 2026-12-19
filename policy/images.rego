package main

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not contains(image_last_segment(container.image), ":")
	not image_has_digest(container.image)
	msg := sprintf("%s image %s must carry a tag or a digest", [container_label(resource, container), container.image])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	image_tag(container.image) == "latest"
	msg := sprintf("%s image %s must not use the latest tag", [container_label(resource, container), container.image])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	is_limnopulse_image(container.image)
	not regex.match(promoted_tag_pattern, image_tag(container.image))
	msg := sprintf("%s image %s must use a main-<40 hex> tag", [container_label(resource, container), container.image])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	is_limnopulse_image(container.image)
	not image_tag(container.image)
	msg := sprintf("%s image %s must use a main-<40 hex> tag", [container_label(resource, container), container.image])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	not is_limnopulse_image(container.image)
	not image_has_digest(container.image)
	msg := sprintf("%s third-party image %s must be pinned by digest", [container_label(resource, container), container.image])
}

deny contains msg if {
	count(limnopulse_tags) > 1
	msg := sprintf("limnopulse images must share one tag, found %v", [sort(limnopulse_tags)])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	is_limnopulse_image(container.image)
	not image_has_digest(container.image)
	msg := sprintf("%s image %s must be pinned by digest", [container_label(resource, container), container.image])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	is_limnopulse_image(container.image)
	image_has_digest(container.image)
	overlay_digest := overlay_digests[image_repository(container.image)]
	image_digest(container.image) != overlay_digest
	msg := sprintf("%s image %s does not match the overlay digest %s", [container_label(resource, container), container.image, overlay_digest])
}

deny contains msg if {
	some resource in workloads
	some container in all_containers(resource)
	is_limnopulse_image(container.image)
	image_has_digest(container.image)
	not overlay_digests[image_repository(container.image)]
	msg := sprintf("%s image %s carries a digest the overlay does not set", [container_label(resource, container), container.image])
}

deny contains msg if {
	some kustomization in kustomizations
	names := {image.name | some image in object.get(kustomization, "images", [])}
	allowed := {sprintf("%s%s", [limnopulse_registry, name]) | some name in limnopulse_image_names}
	core := {sprintf("%s%s", [limnopulse_registry, name]) | some name in core_image_names}
	not names in {core, allowed}
	msg := sprintf("overlay images must be exactly %v or %v, found %v", [sort(core), sort(allowed), sort(names)])
}

deny contains msg if {
	some kustomization in kustomizations
	some image in object.get(kustomization, "images", [])
	image.newName
	image.newName != image.name
	msg := sprintf("overlay image %s must not set newName %s", [image.name, image.newName])
}

deny contains msg if {
	some kustomization in kustomizations
	some image in object.get(kustomization, "images", [])
	not regex.match(promoted_tag_pattern, object.get(image, "newTag", ""))
	msg := sprintf("overlay image %s must set newTag to main-<40 hex>", [image.name])
}

deny contains msg if {
	some kustomization in kustomizations
	tags := {object.get(image, "newTag", "") | some image in object.get(kustomization, "images", [])}
	count(tags) > 1
	msg := sprintf("overlay images must share one newTag, found %v", [sort(tags)])
}

deny contains msg if {
	some kustomization in kustomizations
	some image in object.get(kustomization, "images", [])
	not regex.match(digest_pattern, object.get(image, "digest", ""))
	msg := sprintf("overlay image %s must set a sha256 digest next to newTag", [image.name])
}
