# Retired site graph fixtures

This sanitized graph preserves historical contract-test inputs. It is not a
deployment example. F5 NGINX Ingress resources and references in this directory
exist only for regression coverage of the transition source. The current gateway
target uses Envoy Gateway with Calico BGP and FRR/ECMP.

[retired-component-pins.json](retired-component-pins.json) preserves version/image
metadata for transition-template inspection. It is not part of the current
release or toolchain selection.

Every domain is an example name. The Git URL is deliberately non-resolving; the
offline suite creates its own temporary repository and verifies each Flux root at
an actual immutable synthetic commit. No private Git checkout is performed.

The public platform entrypoints refuse retired gateway effects and live ACME
issuance. Do not include this directory in an operational Flux source path.
