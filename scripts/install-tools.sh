#!/usr/bin/env bash
set -euo pipefail

bin_dir=${1:?bin directory}
mkdir -p "$bin_dir"

install_tool() {
  local name=$1 url=$2 checksum=$3 member=$4
  local work
  work=$(mktemp -d)
  mkdir "$work/extract"
  curl --fail --silent --show-error --location --output "$work/archive.tar.gz" "$url"
  echo "$checksum  $work/archive.tar.gz" | sha256sum --check --quiet
  tar --extract --gzip --file "$work/archive.tar.gz" --directory "$work/extract" "$member"
  install -m 0755 "$work/extract/$member" "$bin_dir/$name"
  rm -rf "$work"
}

install_tool kustomize \
  "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2Fv5.8.3/kustomize_v5.8.3_linux_amd64.tar.gz" \
  cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61 kustomize
install_tool kubeconform \
  "https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz" \
  9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883 kubeconform
install_tool conftest \
  "https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Linux_x86_64.tar.gz" \
  c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985 conftest

install_binary() {
  local name=$1 url=$2 checksum=$3
  local work
  work=$(mktemp -d)
  curl --fail --silent --show-error --location --output "$work/$name" "$url"
  echo "$checksum  $work/$name" | sha256sum --check --quiet
  install -m 0755 "$work/$name" "$bin_dir/$name"
  rm -rf "$work"
}

install_binary cosign \
  "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64" \
  318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
