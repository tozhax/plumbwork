# Third-Party Notices

Plumbwork is MIT-licensed (see `LICENSE`). Several skills are adapted from third-party
open-source projects. Their original copyright and license notices are reproduced below as their
licenses require. Adapted files may have been modified for this harness.

> Maintainer note: licenses were read from each upstream repository's GitHub license metadata.
> Re-check them when syncing a skill (`/audit-upstream --skills`).

| Upstream | License | Skills & Agents in this repository |
|---|---|---|
| [miqdadbadjuber/anti-slop](https://github.com/miqdadbadjuber/anti-slop) | MIT | `ui-refinery` (`skills/ui-refinery/SKILL.md`, `skills/ui-refinery/references/{ui,human-a11y,copywriting,layoutmobile}.md`, `skills/ui-refinery/scripts/{contrast-check,contrast-mcp}.py`) |
| [JayPokale/Chisle](https://github.com/JayPokale/Chisle) | MIT | `templates/chisle.SKILL.template.md` (opt-in project-local `chisle` template) |
| [azrtydxb/procoder](https://github.com/azrtydxb/procoder) | Apache-2.0 | `templates/procoder.SKILL.template.md` (opt-in project-local `procoder` template) |
| [bendrape1-byte/silk-design](https://github.com/bendrape1-byte/silk-design) | MIT | `ui-refinery` (`skills/ui-refinery/references/motion-physics.md`, `skills/ui-refinery/references/motion-physics/`) |
| [affaan-m/everything-claude-code](https://github.com/affaan-m/everything-claude-code) | MIT | `database-migrations`, `harness` (`skills/harness/references/adr.md` & acceptance criteria), `audit` (`skills/audit/references/security-review.md`), `build-error-resolver`, `silent-failure-hunter` |
| [mattpocock/skills](https://github.com/mattpocock/skills) | MIT | `deep-grill`, `diagnosing-bugs`, `harness` (`skills/harness/references/test-design.md`), `retro` |
| [obra/superpowers](https://github.com/obra/superpowers) | MIT | `harness` (`skills/harness/references/test-design.md`), `diagnosing-bugs` (condition polling), `test-adequacy-auditor` |
| [bmad-code-org/BMAD-METHOD](https://github.com/bmad-code-org/BMAD-METHOD) | MIT | `test-adequacy-auditor`, `spec-consistency-auditor`, `harness` (verification of returned findings) |
| [datadog-labs/agent-skills](https://github.com/datadog-labs/agent-skills) | MIT | `diagnosing-bugs` (flaky and non-deterministic test classes) |
| [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official) | Apache-2.0 | `refactoring`, `harness` (`skills/harness/references/dependency-upgrade.md`) |
| [addyosmani/agent-skills](https://github.com/addyosmani/agent-skills) | MIT | `harness` (`skills/harness/references/dependency-upgrade.md`) |
| [rainmanjam/poka-yoke](https://github.com/rainmanjam/poka-yoke) / [github/awesome-copilot](https://github.com/github/awesome-copilot) | MIT | `harness` (`skills/harness/references/mistake-proofing.md`, `skills/harness/references/mistake-proofing-hazards.md`, `skills/harness/references/mistake-proofing-languages.md`) |
| [garrytan/gstack](https://github.com/garrytan/gstack) | MIT | `test-adequacy-auditor` (negative assertion check & branch tree), `harness` (helper reuse threshold) |
| [karpathy/autoresearch](https://github.com/karpathy/autoresearch) & [karpathy/llm-council](https://github.com/karpathy/llm-council) | MIT | `diagnosing-bugs` (Simplicity Criterion & experiment ledger), `harness` (anonymized auditor evaluation) |
| [erkamyaman/rust-anything](https://github.com/erkamyaman/rust-anything) | MIT | `rustify` (multi-language porting patterns, `--end-state`, `--batch`/`FnIndex`, semantic traps, noise taxonomy, `known-diffs.jsonl`, strangler cutover), `rust-harden` (`#[expect(..., reason = "...")]`, `// INFALLIBLE:`) |
| [DeadInternetStudios/100x-engineer-skill](https://github.com/DeadInternetStudios/100x-engineer-skill) | MIT | `ui-refinery` (`skills/ui-refinery/scripts/check_ui_matrix.py` multi-viewport DOM matrix check taxonomy), `harness` (opt-in property ledger with planted-bug red proofs, blinded A/B benchmark evaluation & cross-model self-review concepts) |
| [erkamyaman/safe-anything](https://github.com/erkamyaman/safe-anything) | MIT | `porter` (`porter/mcp_audit.py`, `porter/{sanitizer,analyzer,archive}.py`), `guard` (`guard/doctor.py`, `guard/hooks/{_write_guard,pre_tool_use,_shell_guard}.py`), `audit` (`skills/audit/references/security-review.md` OWASP MASVS, CI/CD & AI agent config security, optional pinned `v1.2.1` pre-scan) |
| [erkamyaman/unslop-anything](https://github.com/erkamyaman/unslop-anything) | MIT | `ui-refinery` (`skills/ui-refinery/scripts/check_ui_slop.py` `UI-3`/`UI-6`–`UI-10`/`UI-20`–`UI-24` Tailwind v4, RTL & web accessibility checks, `skills/ui-refinery/references/native-mobile.md` native mobile tell taxonomy & optional pinned `v3.5.0` pre-scan) |
| [erkamyaman/rea-games](https://github.com/erkamyaman/rea-games) | MIT | `renew` (`skills/renew/SKILL.md`), `game-engineering` (`skills/game-engineering/SKILL.md`: cross-engine `GAME.md` equivalence, fake clock `dt`, recorded RNG tape + cosmetic RNG split, draw-call trace capture, parsed diffs, 3 planted-mutation checks) |
| [erkamyaman/angular-anything](https://github.com/erkamyaman/angular-anything) | MIT | `renew` (`skills/renew/SKILL.md`: Web UI behavioral parity concepts — 2× noise filtering, recorded `fetch`/`XHR` replay, SHA-256 `lock.json`, recording-time secret refusal, `C9` recorded-literal anti-gaming check) |
| [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) | Apache-2.0 | `porter` (`porter/skill_audit.py`: multi-file skill-bundle Python AST source-to-sink taint auditing concepts, `porter/mcp_audit.py`: MCP tool-poisoning & confusable homoglyph rules) |
| [kenryu42/cc-safety-net](https://github.com/kenryu42/cc-safety-net) | MIT | `guard` (`guard/hooks/_shell_guard.py`: command-position `git rm -f` and workspace `xargs rm`/`sh` destructive shell guard concepts) |
| [AgriciDaniel/pya](https://github.com/AgriciDaniel/pya) | MIT | `audit` (`skills/audit/references/security-review.md`: Response-Order Remediation containment sequencing and Dockerfile supply-chain concepts) |
| [ghostsecurity/skills](https://github.com/ghostsecurity/skills) | Apache-2.0 | `audit` (`skills/audit/references/security-review.md`: optional authorized local DAST replay note) |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | MIT | `audit` (`skills/audit/references/boundary-verification-playbooks.md` §7: Attack-Surface Coverage Ledger pattern) |
| [anthropics/defending-code-reference-harness](https://github.com/anthropics/defending-code-reference-harness) | Apache-2.0 | `audit` (`skills/audit/references/boundary-verification-playbooks.md` §8: conditional Hunter -> Fresh-Context Skeptic/Verifier protocol) |
| [codexstar69/bug-hunter](https://github.com/codexstar69/bug-hunter) | MIT | `audit` (`skills/audit/references/boundary-verification-playbooks.md` §8: independent adversarial disproof tie-breaker pattern) |
| [pbakaus/impeccable](https://github.com/pbakaus/impeccable) | Apache-2.0 | `ADR-0024` clean-room pattern inspiration only (Pass 8 token-budget audit gate, UI Stop-gate pre-edit baseline diffing, 2-tier static UI rules & `DESIGN.md` token-drift linting, rendered pixel-contrast checks, `ui-refinery` playbooks, and build-time degraded Porter subagents; zero vendored Apache-2.0 source; excluded from standalone MIT `ui-refinery` plugin catalog) |
| [openai/skills](https://github.com/openai/skills) | Apache-2.0 | `ADR-0027` clean-room pattern inspiration only (interactive Web play-observe-act scenario capture loop concepts in `game_capture.py` and `skills/game-engineering/SKILL.md`; zero vendored Apache-2.0 source; excluded from standalone MIT `game-engineering` plugin catalog) |
| [openai/plugins](https://github.com/openai/plugins) | MIT | `ADR-0027` clean-room pattern inspiration only (anchor-first single-sheet sprite animation workflow in `skills/game-engineering/references/art-pipeline.md`; zero copied source; excluded from standalone plugin catalog) |
| [majidmanzarpour/threejs-game-skills](https://github.com/majidmanzarpour/threejs-game-skills) | MIT | `ADR-0027` clean-room pattern inspiration only (multi-frame burst motion evidence, WebGL software-renderer detection, and 5 universal playability probes across `game_capture.py`, `game-feel-and-level.md`, and `GAME_SPEC.template.md`; zero copied source) |
| [Donchitos/Claude-Code-Game-Studios](https://github.com/Donchitos/Claude-Code-Game-Studios) | MIT | `ADR-0027` clean-room pattern inspiration only (honest `[OBSERVED]`/`[UNVERIFIED]` playtest evidence, `"Not yet playtested by a human"` gap line, 4-bucket feedback triage, `game-director` Lightweight Fast-Path, and non-headless Godot capture notes; zero copied source) |
| [gamedev-skills/awesome-gamedev-agent-skills](https://github.com/gamedev-skills/awesome-gamedev-agent-skills) | Apache-2.0 | `ADR-0027` clean-room pattern inspiration only (quantified feel-trace measurement checks in `game-feel-and-level.md`, browser pre-release input/focus/build traps in `web-2d-3d.md`, and recorded gameplay audio mix verification under Sony ASWG-R001; zero vendored Apache-2.0 source; excluded from standalone MIT `game-engineering` plugin catalog) |
| [htdt/godogen](https://github.com/htdt/godogen) | MIT | `ADR-0027` clean-room pattern inspiration only (Godot 4 `--write-movie` visual capture without `--headless` in `game_capture.py` and `godot4.md`; zero copied source) |
| [cleak/tea-leaves](https://github.com/cleak/tea-leaves) | MIT | `ADR-0027` clean-room pattern inspiration only (Godot `.tscn`/`.tres` static integrity rule `GAME-8` in `check_game_hygiene.py`; zero copied source) |
| [Erodenn/godot-mcp-runtime](https://github.com/Erodenn/godot-mcp-runtime) | MIT | `ADR-0027` clean-room pattern reference only (optional non-mandatory live Godot 4 runtime bridge note in `skills/game-engineering/references/godot4.md`; zero copied source) |

## miqdadbadjuber/anti-slop (MIT)

```text
MIT License

Copyright (c) 2026 Miqdad Badjuber (antislop)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## JayPokale/Chisle (MIT)

```text
MIT License

Copyright (c) 2026 Jay Pokale

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## azrtydxb/procoder (Apache-2.0)

```text
Apache License
                           Version 2.0, January 2004
                        http://www.apache.org/licenses/

   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION

   1. Definitions.

      "License" shall mean the terms and conditions for use, reproduction,
      and distribution as defined by Sections 1 through 9 of this document.

      "Licensor" shall mean the copyright owner or entity authorized by
      the copyright owner that is granting the License.

      "Legal Entity" shall mean the union of the acting entity and all
      other entities that control, are controlled by, or are under common
      control with that entity. For the purposes of this definition,
      "control" means (i) the power, direct or indirect, to cause the
      direction or management of such entity, whether by contract or
      otherwise, or (ii) ownership of fifty percent (50%) or more of the
      outstanding shares, or (iii) beneficial ownership of such entity.

      "You" (or "Your") shall mean an individual or Legal Entity
      exercising permissions granted by this License.

      "Source" form shall mean the preferred form for making modifications,
      including but not limited to software source code, documentation
      source, and configuration files.

      "Object" form shall mean any form resulting from mechanical
      transformation or translation of a Source form, including but
      not limited to compiled object code, generated documentation,
      and conversions to other media types.

      "Work" shall mean the work of authorship, whether in Source or
      Object form, made available under the License, as indicated by a
      copyright notice that is included in or attached to the work
      (an example is provided in the Appendix below).

      "Derivative Works" shall mean any work, whether in Source or Object
      form, that is based on (or derived from) the Work and for which the
      editorial revisions, annotations, elaborations, or other modifications
      represent, as a whole, an original work of authorship. For the purposes
      of this License, Derivative Works shall not include works that remain
      separable from, or merely link (or bind by name) to the interfaces of,
      the Work and Derivative Works thereof.

      "Contribution" shall mean any work of authorship, including
      the original version of the Work and any modifications or additions
      to that Work or Derivative Works thereof, that is intentionally
      submitted to Licensor for inclusion in the Work by the copyright owner
      or by an individual or Legal Entity authorized to submit on behalf of
      the copyright owner. For the purposes of this definition, "submitted"
      means any form of electronic, verbal, or written communication sent
      to the Licensor or its representatives, including but not limited to
      communication on electronic mailing lists, source code control systems,
      and issue tracking systems that are managed by, or on behalf of, the
      Licensor for the purpose of discussing and improving the Work, but
      excluding communication that is conspicuously marked or otherwise
      designated in writing by the copyright owner as "Not a Contribution."

      "Contributor" shall mean Licensor and any individual or Legal Entity
      on behalf of whom a Contribution has been received by Licensor and
      subsequently incorporated within the Work.

   2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      copyright license to reproduce, prepare Derivative Works of,
      publicly display, publicly perform, sublicense, and distribute the
      Work and such Derivative Works in Source or Object form.

   3. Grant of Patent License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      worldwide, non-exclusive, no-charge, royalty-free, irrevocable
      (except as stated in this section) patent license to make, have made,
      use, offer to sell, sell, import, and otherwise transfer the Work,
      where such license applies only to those patent claims licensable
      by such Contributor that are necessarily infringed by their
      Contribution(s) alone or by combination of their Contribution(s)
      with the Work to which such Contribution(s) was submitted. If You
      institute patent litigation against any entity (including a
      cross-claim or counterclaim in a lawsuit) alleging that the Work
      or a Contribution incorporated within the Work constitutes direct
      or contributory patent infringement, then any patent licenses
      granted to You under this License for that Work shall terminate
      as of the date such litigation is filed.

   4. Redistribution. You may reproduce and distribute copies of the
      Work or Derivative Works thereof in any medium, with or without
      modifications, and in Source or Object form, provided that You
      meet the following conditions:

      (a) You must give any other recipients of the Work or
          Derivative Works a copy of this License; and

      (b) You must cause any modified files to carry prominent notices
          stating that You changed the files; and

      (c) You must retain, in the Source form of any Derivative Works
          that You distribute, all copyright, patent, trademark, and
          attribution notices from the Source form of the Work,
          excluding those notices that do not pertain to any part of
          the Derivative Works; and

      (d) If the Work includes a "NOTICE" text file as part of its
          distribution, then any Derivative Works that You distribute must
          include a readable copy of the attribution notices contained
          within such NOTICE file, excluding those notices that do not
          pertain to any part of the Derivative Works, in at least one
          of the following places: within a NOTICE text file distributed
          as part of the Derivative Works; within the Source form or
          documentation, if provided along with the Derivative Works; or,
          within a display generated by the Derivative Works, if and
          wherever such third-party notices normally appear. The contents
          of the NOTICE file are for informational purposes only and
          do not modify the License. You may add Your own attribution
          notices within Derivative Works that You distribute, alongside
          or as an addendum to the NOTICE text from the Work, provided
          that such additional attribution notices cannot be construed
          as modifying the License.

      You may add Your own copyright statement to Your modifications and
      may provide additional or different license terms and conditions
      for use, reproduction, or distribution of Your modifications, or
      for any such Derivative Works as a whole, provided Your use,
      reproduction, and distribution of the Work otherwise complies with
      the conditions stated in this License.

   5. Submission of Contributions. Unless You explicitly state otherwise,
      any Contribution intentionally submitted for inclusion in the Work
      by You to the Licensor shall be under the terms and conditions of
      this License, without any additional terms or conditions.
      Notwithstanding the above, nothing herein shall supersede or modify
      the terms of any separate license agreement you may have executed
      with Licensor regarding such Contributions.

   6. Trademarks. This License does not grant permission to use the trade
      names, trademarks, service marks, or product names of the Licensor,
      except as required for reasonable and customary use in describing the
      origin of the Work and reproducing the content of the NOTICE file.

   7. Disclaimer of Warranty. Unless required by applicable law or
      agreed to in writing, Licensor provides the Work (and each
      Contributor provides its Contributions) on an "AS IS" BASIS,
      WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
      implied, including, without limitation, any warranties or conditions
      of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A
      PARTICULAR PURPOSE. You are solely responsible for determining the
      appropriateness of using or redistributing the Work and assume any
      risks associated with Your exercise of permissions under this License.

   8. Limitation of Liability. In no event and under no legal theory,
      whether in tort (including negligence), contract, or otherwise,
      unless required by applicable law (such as deliberate and grossly
      negligent acts) or agreed to in writing, shall any Contributor be
      liable to You for damages, including any direct, indirect, special,
      incidental, or consequential damages of any character arising as a
      result of this License or out of the use or inability to use the
      Work (including but not limited to damages for loss of goodwill,
      work stoppage, computer failure or malfunction, or any and all
      other commercial damages or losses), even if such Contributor
      has been advised of the possibility of such damages.

   9. Accepting Warranty or Additional Liability. While redistributing
      the Work or Derivative Works thereof, You may choose to offer,
      and charge a fee for, acceptance of support, warranty, indemnity,
      or other liability obligations and/or rights consistent with this
      License. However, in accepting such obligations, You may act only
      on Your own behalf and on Your sole responsibility, not on behalf
      of any other Contributor, and only if You agree to indemnify,
      defend, and hold each Contributor harmless for any liability
      incurred by, or claims asserted against, such Contributor by reason
      of your accepting any such warranty or additional liability.

   END OF TERMS AND CONDITIONS

   APPENDIX: How to apply the Apache License to your work.

      To apply the Apache License to your work, attach the following
      boilerplate notice, with the fields enclosed by brackets "[]"
      replaced with your own identifying information. (Don't include
      the brackets!)  The text should be enclosed in the appropriate
      comment syntax for the file format. We also recommend that a
      file or class name and description of purpose be included on the
      same "printed page" as the copyright notice for easier
      identification within third-party archives.

   Copyright [yyyy] [name of copyright owner]

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
```

## bendrape1-byte/silk-design (MIT)

```text
MIT License

Copyright (c) 2026 Ben Drape

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## affaan-m/everything-claude-code (MIT)

```text
MIT License

Copyright (c) 2026 Affaan Mustafa

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## mattpocock/skills (MIT)

```text
MIT License

Copyright (c) 2026 Matt Pocock

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## obra/superpowers (MIT)

```text
MIT License

Copyright (c) 2025 Jesse Vincent

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## bmad-code-org/BMAD-METHOD (MIT)

```text
MIT License

Copyright (c) 2025 BMad Code, LLC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

TRADEMARK NOTICE:
BMad™, BMad Method™, and BMad Core™ are trademarks of BMad Code, LLC, covering all
casings and variations (including BMAD, bmad, BMadMethod, BMAD-METHOD, etc.). The use of
these trademarks in this software does not grant any rights to use the trademarks
for any other purpose.
```

## datadog-labs/agent-skills (MIT)

```text
MIT License

Copyright (c) 2026, Datadog <info@datadoghq.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## addyosmani/agent-skills (MIT)

```text
MIT License

Copyright (c) 2025 Addy Osmani

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## rainmanjam/poka-yoke & github/awesome-copilot (MIT)

```text
MIT License

Copyright (c) 2026 rainmanjam
Copyright GitHub, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## garrytan/gstack, karpathy/autoresearch & karpathy/llm-council (MIT)

```text
MIT License

Copyright (c) 2026 Garry Tan
Copyright (c) 2026 Andrej Karpathy

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## anthropics/claude-plugins-official (Apache-2.0)

```text
Copyright 2025-2026 Anthropic, PBC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
```

## erkamyaman/rust-anything (MIT)

```text
MIT License

Copyright (c) 2026 Erkam Yaman (erkamyaman)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```



## DeadInternetStudios/100x-engineer-skill (MIT)

```text
MIT License

Copyright (c) 2026 Dead Internet Studios

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## erkamyaman/safe-anything (MIT)

```text
MIT License

Copyright (c) 2026 Erkam Yaman (erkamyaman)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## erkamyaman/unslop-anything (MIT)

```text
MIT License

Copyright (c) 2026 Erkam Yaman (erkamyaman)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## erkamyaman/rea-games (MIT)

```text
MIT License

Copyright (c) 2026 Erkam Yaman (erkamyaman)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## erkamyaman/angular-anything (MIT)

```text
MIT License

Copyright (c) 2026 Erkam Yaman (erkamyaman)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## ADR-0023 Security & Audit Pattern References (MIT / Apache-2.0)

Plumbwork `v3.3.0` (`docs/adr/0023-skill-bundle-taint-audit-shell-safety-and-coverage-ledgers.md`) implements clean-room stdlib Python rules and audit checklists inspired by concepts from the permissive MIT and Apache-2.0 repositories listed above (`NVIDIA/SkillSpector` Apache-2.0, `kenryu42/cc-safety-net` MIT, `AgriciDaniel/pya` MIT, `ghostsecurity/skills` Apache-2.0, `cloudflare/security-audit-skill` MIT, `anthropics/defending-code-reference-harness` Apache-2.0, and `codexstar69/bug-hunter` MIT). No verbatim source code or CC BY-SA material is vendored; see the full Apache License 2.0 text in the `azrtydxb/procoder` / `anthropics/claude-plugins-official` sections above and the standard MIT License terms reproduced in this file.

## ADR-0024 Clean-Room Pattern Inspiration Reference (Apache-2.0)

Plumbwork `v3.3.0` (`docs/adr/0024-token-budgets-ui-baseline-gates-design-drift-and-degraded-porter.md`) implements clean-room stdlib Python gates, checklists, and Porter degradation patterns inspired conceptually by `pbakaus/impeccable` (Apache-2.0). No Apache-2.0 source code, Rust/WASM binaries, or upstream prose is copied or vendored, and `pbakaus/impeccable` is strictly excluded from `PLUGIN_CATALOG["ui-refinery"].third_party_upstreams`. See the full Apache License 2.0 text in the `azrtydxb/procoder` / `anthropics/claude-plugins-official` sections above.

## ADR-0027 Clean-Room Game-Engineering Pattern References (MIT / Apache-2.0)

Plumbwork `v3.4.0` (`docs/adr/0027-stratified-audit-remediation-and-game-runtime-playability.md`) implements clean-room stdlib Python capture/linter rules (`game_capture.py`, `check_game_hygiene.py` `GAME-8`) and original game-engineering playbook guidance inspired conceptually by the verified permissive repositories listed above (`openai/skills` Apache-2.0, `openai/plugins` MIT, `majidmanzarpour/threejs-game-skills` MIT, `Donchitos/Claude-Code-Game-Studios` MIT, `gamedev-skills/awesome-gamedev-agent-skills` Apache-2.0, `htdt/godogen` MIT, `cleak/tea-leaves` MIT, and `Erodenn/godot-mcp-runtime` MIT). No upstream source code or prose is copied or vendored, ambiguous-license and LGPL repositories are excluded, and `PLUGIN_CATALOG["game-engineering"].third_party_upstreams` remains strictly `("erkamyaman/rea-games",)` so standalone MIT `game-engineering` plugin packs carry zero Apache-2.0 contamination. See the full Apache License 2.0 and MIT License terms reproduced in this file.
