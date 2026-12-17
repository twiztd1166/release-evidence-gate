# Contributing

Issues and pull requests are welcome. Describe a reproducible problem and keep each proposed change focused.

For code review: run `python -B -m unittest discover -s tests -v`, the workflow checker and `scripts/demo.py` in a virtual environment. Use synthetic inputs only. Preserve negative cases for path containment, symlinks, duplicate mappings, schema restrictions and YAML representation changes. Keep changes separate from production applications and require relevant checks before merging.

Do not weaken a rejection merely to make a test pass. Document supported syntax and trust boundaries when changing behavior. Follow SECURITY.md for security-sensitive reports.
