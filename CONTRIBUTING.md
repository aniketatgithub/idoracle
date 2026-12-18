# Contributing

Thanks for helping. Ground rules:

- Authorized testing only framing stays in every doc and example.
- Never add target lists or scanning of third-party services.
- Findings must stay canary-confirmed; heuristic-only flags need a
  separate, clearly labeled channel.
- Tests: `python3 -m unittest discover -s tests`. Stdlib only, no new
  runtime dependencies without discussion.
- Sign commits with `git commit -s` (DCO).
