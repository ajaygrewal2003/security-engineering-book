# Launch plan

## Positioning
One sentence: "<tool> is a <category> that <does X> for <users> so they can <outcome>."
Comparison table vs. 2–3 alternatives (honest; include "do nothing" and "write it yourself").

## Pre-launch checklist
- [ ] README with a 60-second quickstart (copy-paste works on a clean machine) and an animated demo
- [ ] Docs site: quickstart, concepts, policy reference, threat model, FAQ, limitations
- [ ] 3+ realistic example policies; a docker-compose demo with a real agent client
- [ ] Tests green in CI; coverage of the policy engine; fuzzing of the parser (Atheris/go-fuzz)
- [ ] Signed release artifacts + SBOM + SLSA provenance; SECURITY.md; CONTRIBUTING.md; LICENSE (Apache-2.0/MIT)
- [ ] Benchmark numbers published with methodology
- [ ] Blog post: the problem, the design, the attack demo, the limits

## Launch week
Day 1: blog + repo public + post to relevant communities (Hacker News "Show HN", r/netsec,
relevant Discords/Slack communities, LinkedIn). Day 2–5: respond to every issue within 24 h; ship a
patch release with the first community fixes (signals a live project).

## After launch (90 days)
- Find 3 design partners who'll run it for real and give feedback (see appendix/startup-gaps.md for how).
- CFP submissions: BSides, OWASP Global AppSec, DEF CON AI Village / Demo Labs, fwd:cloudsec, Black Hat Arsenal.
- Metrics: GitHub stars (vanity, but visible), **weekly active installs/pulls**, issues from real users,
  external contributors, and mentions in other projects.
