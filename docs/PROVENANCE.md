# Provenance

Prepared December 17, 2026, extracted and substantially redesigned from existing private CI evidence-staging and artifact-upload checks. The new implementation retains the generic policy/staging concept and selected credential patterns; filesystem handling, schema enforcement, workflow parsing, package layout, documentation and tests were rewritten or extended.

There is no imported Git history, application code, production configuration, SQL, customer/business evidence or embedded production asset in this package. The private source reference and original file hashes remain in the separate private review receipt rather than this proposed public tree.

Anthony Beckner confirmed the right to release the selected code and authorized publication under MIT with Anthony Beckner as copyright holder on December 17, 2026. Commit-account attribution in the private source was checked during preparation. No legal review has been performed.

Runtime dependency: PyYAML, separately distributed under its upstream MIT license. No PyYAML source or wheel is bundled in the proposed source tree. Build tools and GitHub actions are also obtained separately. The candidate dependency pin is documented in `pyproject.toml`; test receipt states the actual version exercised. No independent dependency vulnerability audit has been performed.

Official references consulted during preparation:

- https://docs.python.org/3/library/os.html
- https://pypi.org/project/PyYAML/6.0.5/
- https://docs.github.com/en/actions/reference/security/secure-use
- https://github.com/actions/checkout/commit/3d3c42e5aac5ba805825da76410c181273ba90b1
- https://github.com/actions/upload-artifact/commit/043fb46d1a93c77aae656e7c1c64a875d1fc6a0a
