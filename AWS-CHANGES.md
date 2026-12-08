# AWS Changes vs upstream

Auto-generated — do not edit by hand. Delta of `main` vs `upstream/main` (patch-id aware: upstream-absorbed changes drop out automatically).
**Total carried changes: 13**

Generated from `cortex-main` @ `a2df3518f4` vs `upstream/main` on 2026-12-08 18:58 UTC.

## Fixes

| Change | Owner | Upstream status | PR | Issue | Commit |
|---|---|---|---|---|---|
| sns: apply api_url to the SNS client only, not the session | benye | none | - | - | [`c84c77b4ac`](https://github.com/amazon-contributing/alertmanager/commit/c84c77b4acab5a556a8db5540ef95ed3caf4eeee) |

## Build/tooling

| Change | Owner | Upstream status | PR | Issue | Commit |
|---|---|---|---|---|---|
| ci: run AWS fork workflows on cortex-main instead of main (#50) | wilsnlaa | none | - | PROMET-12348 | [`e4b8106a29`](https://github.com/amazon-contributing/alertmanager/commit/e4b8106a290874cba0a23a850b7022e78b669aad) |
| Add Slack PR-notification workflow (aws-pr-slack-notify) (#42) | - | none | - | PROMET-12340 | [`584911dd1e`](https://github.com/amazon-contributing/alertmanager/commit/584911dd1e46d88780df24895428f27f45e3be0e) |
| Sync manifest generator: key release-plumbing on paths, not layout (#33) | - | none | - | - | [`a5ad3a0bf8`](https://github.com/amazon-contributing/alertmanager/commit/a5ad3a0bf814f20a9b20847e90f0681dcecf357b) |
| Disable Dependabot version updates: bumps come from upstream via sync (#31) | - | none | - | - | [`1b55bb5e86`](https://github.com/amazon-contributing/alertmanager/commit/1b55bb5e86f1fe4b6372cbbf53a7a4a047731080) |
| Add fork governance: CODEOWNERS, CI, trailer lint, manifest and sync workflows (#30) | - | none | - | - | [`4b9ffc30c8`](https://github.com/amazon-contributing/alertmanager/commit/4b9ffc30c8c3a5a72d77c688bc65d21f189d4b0e) |

## Legacy (pre-process, no trailers)

| Change | Owner | Upstream status | PR | Issue | Commit |
|---|---|---|---|---|---|
| Add wsARN for SNS Config | wubrende | - | - | - | [`715f9f5b3a`](https://github.com/amazon-contributing/alertmanager/commit/715f9f5b3a338f979949158a529de832020cde57) |
| Set default refresh interval to 5m for all receivers | anrajag | - | - | - | [`ed54813a69`](https://github.com/amazon-contributing/alertmanager/commit/ed54813a69ba08f33ebef34d699f6b99bdf5b4ce) |
| Changes related to supporting Pager Duty as a receiver | anrajag | - | - | - | [`666088a4c7`](https://github.com/amazon-contributing/alertmanager/commit/666088a4c7d91dfd6272f0fa2b2929ef2adb5faf) |
| Add alert lifecycle observer | lodovice | - | - | - | [`4d1058abd6`](https://github.com/amazon-contributing/alertmanager/commit/4d1058abd60b3b8f68e756004bf7095c224f54bf) |
| add the paginated version of list alerts api | qinyijie | - | - | - | [`d4bbdf3434`](https://github.com/amazon-contributing/alertmanager/commit/d4bbdf3434ffbe3c161dbab9a06a5925aa2c9a27) |
| Add the alert group info API | qinyijie | - | - | - | [`ccb2fa9b33`](https://github.com/amazon-contributing/alertmanager/commit/ccb2fa9b33cf87685458a4cc9ec9a63572c741d0) |
| add api callback | qinyijie | - | - | - | [`7b7614747e`](https://github.com/amazon-contributing/alertmanager/commit/7b7614747ea870cc2e626d7f42e03b4b5701e2e0) |

