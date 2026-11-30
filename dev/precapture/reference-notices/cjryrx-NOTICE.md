C2 JPEG prequeue routing attribution

Original author: cjryrx, https://github.com/cjryrx/a7c2-precapture
Source: patches/cp_prequeue.S, commit f5c962e01fff00dead79657c4cca90e784f42077.
The retained cjryrx-LICENSE.txt applies to these adapted portions, rather
than the host MIT license. Use is limited to non-commercial research/learning.
Experimental, without warranty; the original license's device/data loss
disclaimer applies. No endorsement by the original author is implied.
No Sony firmware is included in this source directory.

Modifications: per-header admission gate plus marker2, one fixed-resident
phase dispatcher, existing original C2 service calls. No token table copied.
Alpha1 II remains the primary queue/ownership reference; these three JPEG
routes are C2-specific adaptations from the secondary reference.
