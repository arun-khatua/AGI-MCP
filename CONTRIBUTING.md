# Contributing

Fork the repository and create a branch for one change. Follow the README setup in a disposable Linux environment. Run these checks from the project root.

```bash
.localenv/bin/python test_audit.py
.localenv/bin/python test_portable.py
.localenv/bin/python test_reviews.py
TEST_VIRTUAL_SCREEN=yes xvfb-run -a .localenv/bin/python test_features.py
```

The last check requires Xvfb and xauth. Keep capture tests on a virtual display. Describe the problem, expected behavior, checks run and any new permissions in your pull request. Include a regression test for behavior changes. Remove private paths, identifiers and credentials from examples.
