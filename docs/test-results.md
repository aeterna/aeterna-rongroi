# Test results

What has been tested, what was found and fixed, and the commit for each, so anyone can check our work.

Thai: [test-results.th.md](test-results.th.md) · How to help: [CONTRIBUTING.md](../CONTRIBUTING.md#help-test)

## Read this first

- The lab is one virtual machine: Windows 11 on Arm, build 26300. It is not an ordinary gaming PC.
- A passing scenario means the tool showed that one trace. It does not mean the tool finds every cheat.
- No result here says that a PC is clean ([ADR 0002](adr/0002-evidence-not-verdict.md)).
- In 0.20.0, 74 of the 85 rules are still experimental. The full count is in [coverage.md](coverage.md).

## Shown in the lab

All eleven scenarios passed on 2026-12-25 with a build of the 0.20.0 tag ([`383164b`](https://github.com/aeterna/aeterna-rongroi/commit/383164b)). The maintainer built it
from the same source as the release; it is not the released file itself. They also passed on 2026-12-22 with a build of
0.19.0 ([`37181bd`](https://github.com/aeterna/aeterna-rongroi/commit/37181bd)). The runs are listed in [ADR 0076](adr/0076-lab-replay.md).

| Scenario | Added in | Earlier tested build |
|---|---|---|
| [An unsigned program set to start with the user account](../lab/scenarios/autostart/unsigned-program-in-profile-run-key/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [The FiveM folder excluded from Microsoft Defender](../lab/scenarios/defender_exclusion/fivem-folder-excluded/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [The Application event log cleared](../lab/scenarios/evtx/application-log-cleared/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [The Application event log file set to read-only](../lab/scenarios/evtx/application-log-read-only/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [A FiveM name in the hosts file](../lab/scenarios/net_config/fivem-name-in-hosts/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [Script block logging turned off for Windows PowerShell](../lab/scenarios/posture/script-block-logging-off-by-machine-policy/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [Script block logging turned off for PowerShell 7](../lab/scenarios/posture/pwsh-script-block-logging-off-by-machine-policy/README.md) | [`61e149b`](https://github.com/aeterna/aeterna-rongroi/commit/61e149b) | [`2d0c11d`](https://github.com/aeterna/aeterna-rongroi/commit/2d0c11d) |
| [The PC clock changed before a game session](../lab/scenarios/game_windows/clock-changed-before-the-session/README.md) | [`85f4215`](https://github.com/aeterna/aeterna-rongroi/commit/85f4215) | [`508ab46`](https://github.com/aeterna/aeterna-rongroi/commit/508ab46) |
| [A program that still carries its download mark](../lab/scenarios/game_windows/downloaded-program-with-its-zone/README.md) | [`85f4215`](https://github.com/aeterna/aeterna-rongroi/commit/85f4215) | [`508ab46`](https://github.com/aeterna/aeterna-rongroi/commit/508ab46) |
| [A renamed program, run and then deleted](../lab/scenarios/game_windows/renamed-program-run-then-deleted/README.md) | [`85f4215`](https://github.com/aeterna/aeterna-rongroi/commit/85f4215) | [`508ab46`](https://github.com/aeterna/aeterna-rongroi/commit/508ab46) |
| [A program renamed while it was running](../lab/scenarios/game_windows/program-renamed-while-running/README.md) | [`bb1f48f`](https://github.com/aeterna/aeterna-rongroi/commit/bb1f48f) | [`d5c4975`](https://github.com/aeterna/aeterna-rongroi/commit/d5c4975) |

The clock scenario changes the clock twice. The tool listed one of the two changes, in October and again on 0.19.0 and
0.20.0, and why is not known ([ADR 0078](adr/0078-programs-recorded-near-a-game-session.md)). The scenario asks only for at least one.

## Found, fixed and released

Each fix came with an automated test that fails if the problem returns. These were not lab replays.

| Problem | Fixed in | First release | Test |
|---|---|---|---|
| One FiveM folder that could not be read made every rule about FiveM folders unmeasured. | [`5aa8eb2`](https://github.com/aeterna/aeterna-rongroi/commit/5aa8eb2) | 0.3.0 | `a_rule_for_a_place_that_was_read_keeps_its_answer_when_another_place_was_not` |
| An Event Log service that did not answer took the other event log rules down with it. | [`9ec9498`](https://github.com/aeterna/aeterna-rongroi/commit/9ec9498) | 0.3.0 | `a_service_that_never_answers_costs_the_configuration_and_not_the_logs` |
| A failed read could be counted instead of shown. | [`5f42c5c`](https://github.com/aeterna/aeterna-rongroi/commit/5f42c5c) | 0.2.0 | `ss_view_lists_a_read_failed_result_even_though_its_rule_declared_it` |
| Two checks on our own rules could never fail. | [`44dde86`](https://github.com/aeterna/aeterna-rongroi/commit/44dde86) | 0.2.0 | `a_match_field_the_collector_cannot_emit_is_rejected` |
| The overview could say that a scan ran without administrator rights when it had them. | [`56de0ee`](https://github.com/aeterna/aeterna-rongroi/commit/56de0ee) | 0.20.0 | `does not say an administrator's scan ran without those rights` |

The last one was also checked with the released 0.20.0 file, run as administrator on a Windows 11 PC.

Something is added here only when the fix is released and has been checked again. Reports about ways around a detection
are handled privately ([SECURITY.md](../SECURITY.md)).

## Reported by the community

These are results people sent us. We have not repeated them ourselves, and they do not change a rule's status.

No reports yet.

## Tests that would help now

Send the result with the [I tested it](https://github.com/aeterna/aeterna-rongroi/issues/new?template=test-report.yml) form.

1. **Run Self Check once on Windows 10.** Expected: the scan finishes, and anything it could not measure has a reason.
2. **Run Self Check on a PC with an antivirus other than Microsoft Defender.** Expected: the same as above.
3. **Look at the picture of dates in the overview on your own screen.** Expected: no date covers another, and none is cut
   off at the edge. Tell us your screen size and display scale.
4. **Open SS mode with a friend.** Expected: your Windows user name is not shown.
5. **Read your own result.** Tell us which sentence was hard to understand. There is no right answer.
