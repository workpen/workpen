# Changelog

## [0.19.10](https://github.com/workpen/workpen/compare/v0.19.9...v0.19.10) (2027-01-02)


### Bug Fixes

* **windows:** drop execute ACEs left after a token timeout ([#756](https://github.com/workpen/workpen/issues/756)) ([1327486](https://github.com/workpen/workpen/commit/1327486fe420944526f2c923b228544cf53c59ec))
* **windows:** match short and verbatim paths on a token flush ([#758](https://github.com/workpen/workpen/issues/758)) ([76d1e3f](https://github.com/workpen/workpen/commit/76d1e3fe1d71a61337496692623f6fb921a9c591))

## [0.19.9](https://github.com/workpen/workpen/compare/v0.19.8...v0.19.9) (2026-12-31)


### Bug Fixes

* restore overlapping Windows DACLs without dropping a live SID ([#744](https://github.com/workpen/workpen/issues/744)) ([18d6b3e](https://github.com/workpen/workpen/commit/18d6b3e3cbf3edced13e7c6ecee8754aaab6f2e2))
* restore remaining Windows ACL guards after a TEMP error ([#747](https://github.com/workpen/workpen/issues/747)) ([19be865](https://github.com/workpen/workpen/commit/19be8654c80df799bc4b7de25b25ae2e1096ada4))
* **windows:** skip execute ACE restore after a token timeout ([#753](https://github.com/workpen/workpen/issues/753)) ([3c83b6e](https://github.com/workpen/workpen/commit/3c83b6ea15d9a13aaffee0f6c5b64c689c09c943))
* **windows:** start user Python under MXC and honor --timeout during grant ([#750](https://github.com/workpen/workpen/issues/750)) ([6bb2750](https://github.com/workpen/workpen/commit/6bb275099311a15df5e8b355f29a80e137d86a72))
* **windows:** stop walking the Python parent after a token timeout ([#751](https://github.com/workpen/workpen/issues/751)) ([1037a6f](https://github.com/workpen/workpen/commit/1037a6fc0a6d4a9be163085f9ed1ecd2dcc20b63))
* **wrap:** bound dest-deny directory listing ([#748](https://github.com/workpen/workpen/issues/748)) ([7b1111c](https://github.com/workpen/workpen/commit/7b1111c177ed0c1527ff75b25ee41924be77be4b))

## [0.19.8](https://github.com/workpen/workpen/compare/v0.19.7...v0.19.8) (2026-12-29)


### Bug Fixes

* **cli:** cite one-line usage for doctor errors ([#740](https://github.com/workpen/workpen/issues/740)) ([e569bd0](https://github.com/workpen/workpen/commit/e569bd0f9535278902fe9cddbd87d569a87682a1))
* **cli:** cite one-line usage for probe errors ([#739](https://github.com/workpen/workpen/issues/739)) ([6fe75e0](https://github.com/workpen/workpen/commit/6fe75e012e85cc4927e716ccd3d9a1d177bc4252))
* **cli:** cite policy usage for policy --net-proxy 0 ([#735](https://github.com/workpen/workpen/issues/735)) ([13d9478](https://github.com/workpen/workpen/commit/13d947800ea7208f58f8a75149e9ba7ee5566b3b))
* **cli:** name a missing probe command as command not found ([#736](https://github.com/workpen/workpen/issues/736)) ([0c23628](https://github.com/workpen/workpen/commit/0c23628044b890bd3b742b4ac36d9da4d7a96766))
* **cli:** name filesystem-root PathGuard by flag ([#738](https://github.com/workpen/workpen/issues/738)) ([1d2796c](https://github.com/workpen/workpen/commit/1d2796c13a915bf1202bec52fda2a8b2bff587a3))
* **cli:** print only JSON from policy --json ([#734](https://github.com/workpen/workpen/issues/734)) ([747e368](https://github.com/workpen/workpen/commit/747e3684a02d6b95a0926defa00f2a8e6ba70f6a))
* drop an unrestorable temp reparse ACL journal ([#733](https://github.com/workpen/workpen/issues/733)) ([a47b019](https://github.com/workpen/workpen/commit/a47b01953c228bc8ef02c185061a7eea7dc479c1))
* **linux:** name remount when write-deny cannot enter a namespace ([#741](https://github.com/workpen/workpen/issues/741)) ([78677af](https://github.com/workpen/workpen/commit/78677af435fa5586ecccaa346c622a49072bcd41))
* **macos:** resolve Apple CLT python3 stub under Seatbelt ([#742](https://github.com/workpen/workpen/issues/742)) ([485240e](https://github.com/workpen/workpen/commit/485240ea1c37a3fad76e36f0a7f94f1679461e3b))
* print captured mxc output from run_child ([#731](https://github.com/workpen/workpen/issues/731)) ([fed2891](https://github.com/workpen/workpen/commit/fed289158daa2ebaca830dd5a98ff997ef34827a))

## [0.19.7](https://github.com/workpen/workpen/compare/v0.19.6...v0.19.7) (2026-12-28)


### Bug Fixes

* dest-deny an attached interpreter -e body ([#728](https://github.com/workpen/workpen/issues/728)) ([7f1f824](https://github.com/workpen/workpen/commit/7f1f82484814047546e509890face4247dfc18c2))
* honor a failed index restore and a failed seccomp deny ([#727](https://github.com/workpen/workpen/issues/727)) ([d1c278c](https://github.com/workpen/workpen/commit/d1c278c7ccfa299179c1f1a8713b7f227e48e7e1))
* skip a read-write grant that does not open ([#721](https://github.com/workpen/workpen/issues/721)) ([8414660](https://github.com/workpen/workpen/commit/8414660e36ce6301d5acda3ed3fd17677dee0e86))

## [0.19.6](https://github.com/workpen/workpen/compare/v0.19.5...v0.19.6) (2026-12-27)


### Bug Fixes

* refuse a profile walk, skip an interior stamp, and keep dotted write-deny names ([#715](https://github.com/workpen/workpen/issues/715)) ([a864ba7](https://github.com/workpen/workpen/commit/a864ba7f4f5c31288739ad4a82625b87d7e4d557))
* refuse Windows automatic none before the child starts ([#717](https://github.com/workpen/workpen/issues/717)) ([18ec0df](https://github.com/workpen/workpen/commit/18ec0dfe88bc3eb4b7c3f880a6afc7dd8c396887))

## [0.19.5](https://github.com/workpen/workpen/compare/v0.19.4...v0.19.5) (2026-12-26)


### Bug Fixes

* fail closed when a secret name vanishes or a relative path ends in a dot ([#710](https://github.com/workpen/workpen/issues/710)) ([41baab0](https://github.com/workpen/workpen/commit/41baab0592b81cf5512bb95cdd5ac2431c3a32cd))
* lock command, grant, and CLI agreement cells ([#711](https://github.com/workpen/workpen/issues/711)) ([6a73158](https://github.com/workpen/workpen/commit/6a73158e85f37d4d6fca2b84e9637628325c8c1b))
* skip a missing unwalked child and cache the Token read stamp ([#708](https://github.com/workpen/workpen/issues/708)) ([83f0757](https://github.com/workpen/workpen/commit/83f07573a69a19873579a4163b175335d089f41b))

## [0.19.4](https://github.com/workpen/workpen/compare/v0.19.3...v0.19.4) (2026-12-25)


### Bug Fixes

* skip the Token stamp and cache unwalked deny scans ([#704](https://github.com/workpen/workpen/issues/704)) ([41efa51](https://github.com/workpen/workpen/commit/41efa5178b58896d13d7ee82487f7f6722f1177c))

## [0.19.3](https://github.com/workpen/workpen/compare/v0.19.2...v0.19.3) (2026-12-25)


### Bug Fixes

* compile deny globs once per policy ([#700](https://github.com/workpen/workpen/issues/700)) ([db1f787](https://github.com/workpen/workpen/commit/db1f787236f56332009fde2933cba2fb95769d10))

## [0.19.2](https://github.com/workpen/workpen/compare/v0.19.1...v0.19.2) (2026-12-23)


### Bug Fixes

* doctor exit follows kernel facts and why takes a dash path ([#697](https://github.com/workpen/workpen/issues/697)) ([4bbce57](https://github.com/workpen/workpen/commit/4bbce5720e2fbfaa975567a6c100fc379b2f4b93))
* keep toolchain secrets off the Everyone-deny ACE ([#690](https://github.com/workpen/workpen/issues/690)) ([80a1db2](https://github.com/workpen/workpen/commit/80a1db221b6ca94d88fba6925733d9e6f48b2e66))
* name docker spawn and wait errors ([#698](https://github.com/workpen/workpen/issues/698)) ([f916468](https://github.com/workpen/workpen/commit/f916468ff01b64bc7fc4b5525b0cbe09f543def2))
* policy refuses a docker host-path program ([#695](https://github.com/workpen/workpen/issues/695)) ([8c9c9ab](https://github.com/workpen/workpen/commit/8c9c9ab5674472578eb214c8a76a6d45adab713c))
* quiet zsh and fish in with_bash_noprofile ([#692](https://github.com/workpen/workpen/issues/692)) ([09467cf](https://github.com/workpen/workpen/commit/09467cf2332d9827a1a444fe7bb7b3009dfbefde))
* report policy refusals and json denial reasons ([#694](https://github.com/workpen/workpen/issues/694)) ([f72a1dc](https://github.com/workpen/workpen/commit/f72a1dcd776a9135097a7a4d34a79d2da95823a8))

## [0.19.1](https://github.com/workpen/workpen/compare/v0.19.0...v0.19.1) (2026-12-23)


### Bug Fixes

* print why a probe child did not start ([#688](https://github.com/workpen/workpen/issues/688)) ([6fc2625](https://github.com/workpen/workpen/commit/6fc262531b924d81f6d18285bca75fa7fe02d2be))
* read a file id when the file itself cannot be opened ([#687](https://github.com/workpen/workpen/issues/687)) ([d4e7268](https://github.com/workpen/workpen/commit/d4e72685aef1c140507ae6ea8c633425158912b3))
* secret-path checks, wslc enforcement, walk-cap hardlinks, and caller probe ([#685](https://github.com/workpen/workpen/issues/685)) ([84b2ba0](https://github.com/workpen/workpen/commit/84b2ba06ac1029f0321c4d21769d6733e124d005))

## [0.19.0](https://github.com/workpen/workpen/compare/v0.18.5...v0.19.0) (2026-12-22)


### Features

* report jail enforcement and probe one child ([#679](https://github.com/workpen/workpen/issues/679)) ([8ceb921](https://github.com/workpen/workpen/commit/8ceb921aabe1eaf29399fdd1387e5716cf4528fa))


### Bug Fixes

* install the MXC pool hook once ([#676](https://github.com/workpen/workpen/issues/676)) ([a16de8d](https://github.com/workpen/workpen/commit/a16de8d8847d5ecea57beac81ca80b5b651cc7dd))

## [0.18.5](https://github.com/workpen/workpen/compare/v0.18.4...v0.18.5) (2026-12-21)


### Bug Fixes

* exit 3 when policy would refuse a command ([#673](https://github.com/workpen/workpen/issues/673)) ([83be537](https://github.com/workpen/workpen/commit/83be537b898d2aa1df32682614cfad136a4d6e2a))
* peel bash dollar quotes and decoded Python secret paths ([#671](https://github.com/workpen/workpen/issues/671)) ([4604d19](https://github.com/workpen/workpen/commit/4604d1934db11dc0b5bca80b164ac23987d523f1))
* say when Windows none leaves the host network ([#674](https://github.com/workpen/workpen/issues/674)) ([5a3ba9a](https://github.com/workpen/workpen/commit/5a3ba9a54e634b569256cada08895f3f4c07f50d))

## [0.18.4](https://github.com/workpen/workpen/compare/v0.18.3...v0.18.4) (2026-12-21)


### Bug Fixes

* pin write-deny symlinks and root the command-string scan ([#667](https://github.com/workpen/workpen/issues/667)) ([68a60ff](https://github.com/workpen/workpen/commit/68a60ff4a75be22f0f8f7bd0f3bdd576db920310))

## [0.18.3](https://github.com/workpen/workpen/compare/v0.18.2...v0.18.3) (2026-12-20)


### Bug Fixes

* allow a drive-relative .env in the command-string scan ([#653](https://github.com/workpen/workpen/issues/653)) ([9816c11](https://github.com/workpen/workpen/commit/9816c11d6d902681f2054bfce254a672f7354af1))
* close the jail holes found since v0.18.0 ([#662](https://github.com/workpen/workpen/issues/662)) ([e9f6646](https://github.com/workpen/workpen/commit/e9f664660e4f878686fbbc98536d975b7dd01db3))
* deny bare secret stream names and correct help text ([#655](https://github.com/workpen/workpen/issues/655)) ([f6ab85f](https://github.com/workpen/workpen/commit/f6ab85f68d564db4c8633ff6ceea859c78e0944a))
* do not report ARM64 x64 hooks as patched ([#663](https://github.com/workpen/workpen/issues/663)) ([8998b5f](https://github.com/workpen/workpen/commit/8998b5f9e8135a1eea65277a1774d0bd6e20a92b))

## [0.18.2](https://github.com/workpen/workpen/compare/v0.18.1...v0.18.2) (2026-12-19)


### Bug Fixes

* allow a comparison label that is a bare drive ([#649](https://github.com/workpen/workpen/issues/649)) ([23da464](https://github.com/workpen/workpen/commit/23da4642e393cada1c1c4e22a3a06e3bc278ebcb))
* classify argv dests and match write-deny to the threat model ([#651](https://github.com/workpen/workpen/issues/651)) ([e9974ab](https://github.com/workpen/workpen/commit/e9974abd8701bfa45c2584fb86519d78deb4b24d))

## [0.18.1](https://github.com/workpen/workpen/compare/v0.18.0...v0.18.1) (2026-12-19)


### Bug Fixes

* keep Windows jail grants from false refusals ([#637](https://github.com/workpen/workpen/issues/637)) ([1328e33](https://github.com/workpen/workpen/commit/1328e33805dc3dc2b3d11bf7e17ded228d92b665))
* pin mxc-sdk 1.3.0 and run the Windows 11 jail proofs ([#643](https://github.com/workpen/workpen/issues/643)) ([0959c86](https://github.com/workpen/workpen/commit/0959c86531c24aaf8dff4f2694c87a1b2b13bf88))
* prove node and the WSL write-deny guest ([#639](https://github.com/workpen/workpen/issues/639)) ([57ec86f](https://github.com/workpen/workpen/commit/57ec86f33e7a4b77eaf41bc99b1626e3a7556eff))

## [0.18.0](https://github.com/workpen/workpen/compare/v0.17.1...v0.18.0) (2026-12-18)


### Features

* add an opt-in WSLC jail backend ([#631](https://github.com/workpen/workpen/issues/631)) ([3ba523e](https://github.com/workpen/workpen/commit/3ba523e46ad422e806cc9e5ff647cfa90a9b16ca))


### Bug Fixes

* deny a new .env leaf on the native process container ([#620](https://github.com/workpen/workpen/issues/620)) ([61b6a85](https://github.com/workpen/workpen/commit/61b6a85e4b2a831171a8cfdb6acb24709795333e))
* fail closed when a WSLC secret file id cannot be read ([#632](https://github.com/workpen/workpen/issues/632)) ([efaf363](https://github.com/workpen/workpen/commit/efaf36309b97d592434251f4c83de88ebd2fc1ec))
* patch OpenClipboard before the native MXC child entry runs ([#622](https://github.com/workpen/workpen/issues/622)) ([e5ff276](https://github.com/workpen/workpen/commit/e5ff276a38fb038a346d652601e3c7fc64ffd5e4))

## [0.17.1](https://github.com/workpen/workpen/compare/v0.17.0...v0.17.1) (2026-12-16)


### Bug Fixes

* depend on nono 0.84 and tell doctor only docker is probed ([#616](https://github.com/workpen/workpen/issues/616)) ([b0151c5](https://github.com/workpen/workpen/commit/b0151c59c490bc5ed924c5b81e769b9deb6ced84))
* keep write denies readable and let native pipes start ([#615](https://github.com/workpen/workpen/issues/615)) ([1645568](https://github.com/workpen/workpen/commit/16455689bbee19b39962dbab334dee2eb1171330))
* retarget native Win32 semaphores and mutexes ([#611](https://github.com/workpen/workpen/issues/611)) ([b5eaa45](https://github.com/workpen/workpen/commit/b5eaa4593b6bd8ecb66edd71a75de53c6768c69b))

## [0.17.0](https://github.com/workpen/workpen/compare/v0.16.6...v0.17.0) (2026-12-16)


### Features

* replace existing files and skip a toolchain open ([#604](https://github.com/workpen/workpen/issues/604)) ([2615263](https://github.com/workpen/workpen/commit/261526383523a73865c09f758e0266cb2bbf4872))


### Bug Fixes

* print MXC child output and matched dest-deny paths ([#607](https://github.com/workpen/workpen/issues/607)) ([cdb4b20](https://github.com/workpen/workpen/commit/cdb4b20fd8ae6ff3c99ad7047492cd202ca5f39a))
* skip a vanished dest-deny directory ([#606](https://github.com/workpen/workpen/issues/606)) ([7e79b65](https://github.com/workpen/workpen/commit/7e79b6572242e1b7bbd7d70693ccae70040b0912))
* skip restore when the jail temp directory is already gone ([#608](https://github.com/workpen/workpen/issues/608)) ([1f2436e](https://github.com/workpen/workpen/commit/1f2436e4d1b4976d0755312c4eae5fe01200ebb5))

## [0.16.6](https://github.com/workpen/workpen/compare/v0.16.5...v0.16.6) (2026-12-15)


### Bug Fixes

* accept brace alternation and backslash escapes in dest-deny globs ([#595](https://github.com/workpen/workpen/issues/595)) ([2caa6a6](https://github.com/workpen/workpen/commit/2caa6a600016e872bfa6fa65e3d79a979145fdab))
* allow a one-file grant to use proxy-only network ([#597](https://github.com/workpen/workpen/issues/597)) ([8bc91ec](https://github.com/workpen/workpen/commit/8bc91ecf55c8d2fb322e1456762e3c60a17f7df2))
* drop create-files on read_only and refuse an unenforceable Windows prefix ([#591](https://github.com/workpen/workpen/issues/591)) ([c88c2b6](https://github.com/workpen/workpen/commit/c88c2b6f895db597a08a25cf605a31c542dd6e3c))
* exec Docker guest shells by absolute path ([#598](https://github.com/workpen/workpen/issues/598)) ([3519df9](https://github.com/workpen/workpen/commit/3519df9006ba8b4f4ec54aa887a1bb8e78812969))
* send an MXC working directory as the matching grant spelling ([#594](https://github.com/workpen/workpen/issues/594)) ([9a2cc0a](https://github.com/workpen/workpen/commit/9a2cc0a22371a9e5145f09f1070bee4e5813c544))
* stop an MXC launch when two paths can be one file ([#599](https://github.com/workpen/workpen/issues/599)) ([c856e22](https://github.com/workpen/workpen/commit/c856e229a6299622ca09f8a9c7c22e5c442efa92))
* use host networking for an open Docker jail ([#596](https://github.com/workpen/workpen/issues/596)) ([ac6d80f](https://github.com/workpen/workpen/commit/ac6d80f29cd1230610ccd05f38900e3a1a94fb92))

## [0.16.5](https://github.com/workpen/workpen/compare/v0.16.4...v0.16.5) (2026-12-14)


### Bug Fixes

* honor a denied temp directory and the numbered MSYS launcher ([#581](https://github.com/workpen/workpen/issues/581)) ([b2a49ca](https://github.com/workpen/workpen/commit/b2a49ca7209970e3cd97f0eb6b5e22fd309376d0))
* **macos:** let make check pass clippy ([#577](https://github.com/workpen/workpen/issues/577)) ([5395f4a](https://github.com/workpen/workpen/commit/5395f4a4dd8a58ac8dd36c2dc88c7107748c3451))
* **mxc:** do not cancel paths whose keys are not one object ([#575](https://github.com/workpen/workpen/issues/575)) ([43f4842](https://github.com/workpen/workpen/commit/43f4842528edd2d35ecead0d604e795883aca136))

## [0.16.4](https://github.com/workpen/workpen/compare/v0.16.3...v0.16.4) (2026-12-13)


### Bug Fixes

* hook the clipboard before resume and fail an unreadable read root ([#573](https://github.com/workpen/workpen/issues/573)) ([6c8fadd](https://github.com/workpen/workpen/commit/6c8faddc3c8cf039a1f50408294af6136b0a72c4))
* **macos:** continue a pre-exec stop waitpid has not reported ([#572](https://github.com/workpen/workpen/issues/572)) ([8b1ef92](https://github.com/workpen/workpen/commit/8b1ef92cb46e2692a2dcfbdc6c0543b58feaf37c))
* **mxc:** do not cancel when an unresolved file is inside a known directory ([#569](https://github.com/workpen/workpen/issues/569)) ([e273748](https://github.com/workpen/workpen/commit/e273748f0c16ec1514016b15d6d9e38d614b7724))

## [0.16.3](https://github.com/workpen/workpen/compare/v0.16.2...v0.16.3) (2026-12-12)


### Bug Fixes

* fail a partial Windows read root and hide Landlock secrets created after launch ([#566](https://github.com/workpen/workpen/issues/566)) ([e128ef6](https://github.com/workpen/workpen/commit/e128ef67e9c253e58226c0bc22e8c37f43227d50))
* fail closed when a skipped remount still shows a secret ([#567](https://github.com/workpen/workpen/issues/567)) ([60d75dd](https://github.com/workpen/workpen/commit/60d75ddd3a83c2bc856d58f889d74a68cee094de))
* **mxc:** keep an unresolved path from canceling the container ([#564](https://github.com/workpen/workpen/issues/564)) ([5bd2ac4](https://github.com/workpen/workpen/commit/5bd2ac4055451f515d5961c36eb8121b967ca6a3))

## [0.16.2](https://github.com/workpen/workpen/compare/v0.16.1...v0.16.2) (2026-12-11)


### Bug Fixes

* **mxc:** start a pooled container and drop a nested write grant ([#558](https://github.com/workpen/workpen/issues/558)) ([691ee89](https://github.com/workpen/workpen/commit/691ee89b565d67f52cde9e852d7164eb2e7315c9))

## [0.16.1](https://github.com/workpen/workpen/compare/v0.16.0...v0.16.1) (2026-12-11)


### Bug Fixes

* deny OpenClipboard inside a process container ([#540](https://github.com/workpen/workpen/issues/540)) ([2f9c6c6](https://github.com/workpen/workpen/commit/2f9c6c64ce6cf41da34ee9b30002a1b409e4f94c))
* **jail:** hook descendant creates and hold dest deny across processes ([#553](https://github.com/workpen/workpen/issues/553)) ([46d5c28](https://github.com/workpen/workpen/commit/46d5c28d93e793973fc0124f31d2c473c6b2ddc7))
* **jail:** keep dest deny until the last jail exits ([#543](https://github.com/workpen/workpen/issues/543)) ([e22a448](https://github.com/workpen/workpen/commit/e22a448995d7a47373c368ebb8d265cb687d3a59))
* **jail:** undo a failed mode hide and retry an interrupted guest wait ([#554](https://github.com/workpen/workpen/issues/554)) ([dac1795](https://github.com/workpen/workpen/commit/dac179524b78921049be0b76e41f6a5b0f7544dc))
* score unmeasured cells and close post-launch jail reads ([#537](https://github.com/workpen/workpen/issues/537)) ([fa1a005](https://github.com/workpen/workpen/commit/fa1a0053890aca8e2468498375d9186f249a3661))
* **windows:** return while a start /b descendant is still running ([#541](https://github.com/workpen/workpen/issues/541)) ([d3461d9](https://github.com/workpen/workpen/commit/d3461d95df7d155cb51d83daa6d09b8a51d0a0c5))

## [0.16.0](https://github.com/workpen/workpen/compare/v0.15.2...v0.16.0) (2026-12-09)


### Features

* cover WSL interop, macOS dest-deny, MXC preflight, and the jail corpus ([#529](https://github.com/workpen/workpen/issues/529)) ([5d5e0d0](https://github.com/workpen/workpen/commit/5d5e0d0c102fffc2ec9895ab28c9b4cfed50f6d2))

## [0.15.2](https://github.com/workpen/workpen/compare/v0.15.1...v0.15.2) (2026-12-09)


### Bug Fixes

* **windows:** dest-deny cap, loopback, and bash fork stderr ([#521](https://github.com/workpen/workpen/issues/521)) ([0173619](https://github.com/workpen/workpen/commit/01736199888681f156150e1baf87d1789482aabe))

## [0.15.1](https://github.com/workpen/workpen/compare/v0.15.0...v0.15.1) (2026-12-09)


### Bug Fixes

* **cli:** exit 1 when why refuses a home root ([#515](https://github.com/workpen/workpen/issues/515)) ([4639fb8](https://github.com/workpen/workpen/commit/4639fb865fa6438a2d20df6b0a21d505e00ad7a4))
* fail closed on one-file signal scope and keep the MXC launcher out of the workspace ([#511](https://github.com/workpen/workpen/issues/511)) ([f156f2d](https://github.com/workpen/workpen/commit/f156f2d4617bfdfaff0b2bd4e916e9c51a22cb8c))
* **windows:** continue a held breakpoint before joining pipes ([#516](https://github.com/workpen/workpen/issues/516)) ([f1d9f17](https://github.com/workpen/workpen/commit/f1d9f179d270ac3d0d503e9533958d7644c0c581))
* **windows:** continue the debug exit before joining stdio ([#513](https://github.com/workpen/workpen/issues/513)) ([001a8f8](https://github.com/workpen/workpen/commit/001a8f80d1dcaa635ee08f425094811cf09b48f7))
* **windows:** continue the debug exit when the debug wait fails ([#514](https://github.com/workpen/workpen/issues/514)) ([efddc48](https://github.com/workpen/workpen/commit/efddc48926f453695127e744af6e021849d3e287))

## [0.15.0](https://github.com/workpen/workpen/compare/v0.14.2...v0.15.0) (2026-12-08)


### Features

* add proxy-only network, write deny, private temp, and Unix Docker ([#498](https://github.com/workpen/workpen/issues/498)) ([a3161e7](https://github.com/workpen/workpen/commit/a3161e73771da9a54733e5609bfd61fc85b80263))


### Bug Fixes

* let macOS Seatbelt finish before the caller timeout ([#502](https://github.com/workpen/workpen/issues/502)) ([6f5d3ec](https://github.com/workpen/workpen/commit/6f5d3ece791e4f555785a25c862097337d3aed55))
* **mxc:** let a Git bash pipe return in the process container ([#499](https://github.com/workpen/workpen/issues/499)) ([d756302](https://github.com/workpen/workpen/commit/d756302544c145a5a76e1d1faf80c90e3f1a7358))
* stop treating guest paths as Docker host tools ([#507](https://github.com/workpen/workpen/issues/507)) ([2b700fc](https://github.com/workpen/workpen/commit/2b700fce44ba8c4e12fabe2ff1cbdafa21bc4341))
* **windows:** drop a platform temp allow after the writer is killed ([#506](https://github.com/workpen/workpen/issues/506)) ([a218bf6](https://github.com/workpen/workpen/commit/a218bf669d6a216952b77f1decf6a13aee64e13d))
* **windows:** reap leaked MSYS children and cover cygheap retry ([#505](https://github.com/workpen/workpen/issues/505)) ([8f5bc5a](https://github.com/workpen/workpen/commit/8f5bc5a0bd4ce641c8011493e6a081e7caf5d9b5))

## [0.14.2](https://github.com/workpen/workpen/compare/v0.14.1...v0.14.2) (2026-12-06)


### Bug Fixes

* **jail:** close Unix network and dest-deny gaps ([#491](https://github.com/workpen/workpen/issues/491)) ([99183af](https://github.com/workpen/workpen/commit/99183af05a2d583f5e15e34452338ba70ab62f82))

## [0.14.1](https://github.com/workpen/workpen/compare/v0.14.0...v0.14.1) (2026-12-06)


### Bug Fixes

* **windows:** give private MSYS bash a /tmp, ls, and cmd start ([#482](https://github.com/workpen/workpen/issues/482)) ([a19fb83](https://github.com/workpen/workpen/commit/a19fb836d616b8a5272157f64403a10543f4813b))
* **windows:** start Git bash and git in the MXC container ([#488](https://github.com/workpen/workpen/issues/488)) ([7618f0e](https://github.com/workpen/workpen/commit/7618f0e42801f6dd9ddb180f39f4ab4fd3427cc6))

## [0.14.0](https://github.com/workpen/workpen/compare/v0.13.5...v0.14.0) (2026-12-05)


### Features

* **windows:** run the Docker jail after a local daemon probe ([#476](https://github.com/workpen/workpen/issues/476)) ([d9e28ce](https://github.com/workpen/workpen/commit/d9e28ce5ed4bb585ebdfe477e3348ce857a00bba))


### Bug Fixes

* **windows:** fail closed when wslc is not compiled ([#473](https://github.com/workpen/workpen/issues/473)) ([17b120c](https://github.com/workpen/workpen/commit/17b120ce5a22c503838c3c77be37b4caab6de456))
* **windows:** jail an MSYS image on a private msys-2.0.dll copy ([#477](https://github.com/workpen/workpen/issues/477)) ([0d61430](https://github.com/workpen/workpen/commit/0d6143086f9a4f6dbfd66a7a5e426fa1e9000866))

## [0.13.5](https://github.com/workpen/workpen/compare/v0.13.4...v0.13.5) (2026-12-04)


### Bug Fixes

* keep a batch bang from expanding in cmd ([#472](https://github.com/workpen/workpen/issues/472)) ([e3865bb](https://github.com/workpen/workpen/commit/e3865bb8d10533d8a3d4d640bb929e6afa018fd2))
* **windows:** start Git usr\bin printf in the process container ([#468](https://github.com/workpen/workpen/issues/468)) ([0570bd5](https://github.com/workpen/workpen/commit/0570bd546f8797fa14bf40686f5718d493cd7472))

## [0.13.4](https://github.com/workpen/workpen/compare/v0.13.3...v0.13.4) (2026-12-04)


### Bug Fixes

* keep a batch percent from expanding in cmd ([#462](https://github.com/workpen/workpen/issues/462)) ([6991e23](https://github.com/workpen/workpen/commit/6991e23c70ac8ac34c29468432caaeb0efdd01a8))
* **windows:** start unpackaged PowerShell in the MXC backend ([#465](https://github.com/workpen/workpen/issues/465)) ([918f309](https://github.com/workpen/workpen/commit/918f3091b6d13176f5ca69c631f84a486d74ae0d))

## [0.13.3](https://github.com/workpen/workpen/compare/v0.13.2...v0.13.3) (2026-12-04)


### Bug Fixes

* hold the MSYS lock until the Git bash process exits ([#458](https://github.com/workpen/workpen/issues/458)) ([8be2dd9](https://github.com/workpen/workpen/commit/8be2dd937eb83b24725d5af8320d1ef59cd58c90))
* keep a batch argument from becoming a cmd command ([#459](https://github.com/workpen/workpen/issues/459)) ([a6bd882](https://github.com/workpen/workpen/commit/a6bd882789c2300e36d416adbb43aeb424f01240))

## [0.13.2](https://github.com/workpen/workpen/compare/v0.13.1...v0.13.2) (2026-12-04)


### Bug Fixes

* grant existing MSYS mutexes before the child starts ([#456](https://github.com/workpen/workpen/issues/456)) ([56a2f04](https://github.com/workpen/workpen/commit/56a2f04e183643375a0c0f3d32b157c08b3dafe0))

## [0.13.1](https://github.com/workpen/workpen/compare/v0.13.0...v0.13.1) (2026-12-04)


### Bug Fixes

* serialize the MSYS shared-directory grant ([#454](https://github.com/workpen/workpen/issues/454)) ([c7edf10](https://github.com/workpen/workpen/commit/c7edf100e4be134cb2bde7effb61caff8bef74d4))

## [0.13.0](https://github.com/workpen/workpen/compare/v0.12.0...v0.13.0) (2026-12-04)


### Features

* link mxc-sdk for the Windows process container ([#452](https://github.com/workpen/workpen/issues/452)) ([38ff9c8](https://github.com/workpen/workpen/commit/38ff9c821cfe4d324d630f18eded2858cfbdfb91))

## [0.12.0](https://github.com/workpen/workpen/compare/v0.11.9...v0.12.0) (2026-12-04)


### Features

* add a Docker CLI Windows backend ([#447](https://github.com/workpen/workpen/issues/447)) ([0f57fd1](https://github.com/workpen/workpen/commit/0f57fd1cb3abca74cb7616f29119ca787e17912f))
* add MXC process container and WSL containers ([#446](https://github.com/workpen/workpen/issues/446)) ([9c71932](https://github.com/workpen/workpen/commit/9c71932469591655cbb181b3b2405f84724b7ad3))
* select a Windows jail backend ([#445](https://github.com/workpen/workpen/issues/445)) ([2ca39b8](https://github.com/workpen/workpen/commit/2ca39b872dd772daa0492037fc399e2dac8b27e7))

## [0.11.9](https://github.com/workpen/workpen/compare/v0.11.8...v0.11.9) (2026-12-03)


### Bug Fixes

* **windows:** do not hold the clipboard station mutex for the whole jail ([#442](https://github.com/workpen/workpen/issues/442)) ([20c5679](https://github.com/workpen/workpen/commit/20c56790a475a652ed518203e45e40235064baba))
* **windows:** drop the package allow on files created during a read grant ([#440](https://github.com/workpen/workpen/issues/440)) ([8db97d7](https://github.com/workpen/workpen/commit/8db97d7e18636c32ea4da06a18de29ea4a7dd127))
* **windows:** run a bare .cmd or .bat name in the jail ([#436](https://github.com/workpen/workpen/issues/436)) ([e5fbe13](https://github.com/workpen/workpen/commit/e5fbe1342a3fa43ca444822cba0ec52ef5af56d7))
* **windows:** skip x64 hooks in a 32-bit cmd.exe ([#443](https://github.com/workpen/workpen/issues/443)) ([fbdd891](https://github.com/workpen/workpen/commit/fbdd891f25b644ebe7522eab3493a468c5360ae1))
* **windows:** start the jail when a sibling file cannot take the execute grant ([#439](https://github.com/workpen/workpen/issues/439)) ([61f556d](https://github.com/workpen/workpen/commit/61f556d51b7f6e572104c70b4ea9598c9d7a46a5))

## [0.11.8](https://github.com/workpen/workpen/compare/v0.11.7...v0.11.8) (2026-12-03)


### Bug Fixes

* **windows:** keep the clipboard block on the jailed child ([#433](https://github.com/workpen/workpen/issues/433)) ([74a905a](https://github.com/workpen/workpen/commit/74a905a1e30af7f81071547ee863faa76d14f41e))

## [0.11.7](https://github.com/workpen/workpen/compare/v0.11.6...v0.11.7) (2026-12-03)


### Bug Fixes

* **windows:** hide open-run reads and keep reexec timeout output ([#419](https://github.com/workpen/workpen/issues/419)) ([15fdbb6](https://github.com/workpen/workpen/commit/15fdbb65afec7bf033f82dbb54974ef4c90ab74a))

## [0.11.6](https://github.com/workpen/workpen/compare/v0.11.5...v0.11.6) (2026-12-02)


### Bug Fixes

* **windows:** bound the jail deadline and kill the helper child ([#414](https://github.com/workpen/workpen/issues/414)) ([69d20f2](https://github.com/workpen/workpen/commit/69d20f2c89e9336bc95eaaab40f13d2ce66b52bf))
* **windows:** honor jail network, temp, clipboard, and MSYS grants ([#413](https://github.com/workpen/workpen/issues/413)) ([2d520e3](https://github.com/workpen/workpen/commit/2d520e3a4bbe553de36cb6cb46c01806215dc936))

## [0.11.5](https://github.com/workpen/workpen/compare/v0.11.4...v0.11.5) (2026-12-02)


### Bug Fixes

* **windows:** open NUL from a process the jailed child starts ([#409](https://github.com/workpen/workpen/issues/409)) ([33aae60](https://github.com/workpen/workpen/commit/33aae609ec12df44e91d9af2d5c36e3863ef2d53))
* **windows:** run Git usr\bin\ls.exe in the Windows jails ([#410](https://github.com/workpen/workpen/issues/410)) ([a1a8bcd](https://github.com/workpen/workpen/commit/a1a8bcd58fa55531e46235656d848e855945d8ea))
* **windows:** run workspace cmd and bat files in the jail ([#407](https://github.com/workpen/workpen/issues/407)) ([052b0a1](https://github.com/workpen/workpen/commit/052b0a11a9e7ff20ab1926624750f126bd601d28))

## [0.11.4](https://github.com/workpen/workpen/compare/v0.11.3...v0.11.4) (2026-12-02)


### Bug Fixes

* **windows:** deny clipboard access when the session has no desktop ([#401](https://github.com/workpen/workpen/issues/401)) ([2f3e87c](https://github.com/workpen/workpen/commit/2f3e87ce08b4789ad772a488ea0c2c20c5429e22))
* **windows:** journal jail ACL edits so a kill can be repaired ([#400](https://github.com/workpen/workpen/issues/400)) ([c97576a](https://github.com/workpen/workpen/commit/c97576a3f64e12e0b79d82cf570401fd71a058a4))
* **windows:** refuse Windows PowerShell before the process starts ([#395](https://github.com/workpen/workpen/issues/395)) ([400d46b](https://github.com/workpen/workpen/commit/400d46ba18fb60b16ea4704a444bcb355451f22b))

## [0.11.3](https://github.com/workpen/workpen/compare/v0.11.2...v0.11.3) (2026-12-01)


### Bug Fixes

* **windows:** list a workspace, write NUL, and connect to loopback ([#393](https://github.com/workpen/workpen/issues/393)) ([b387fcb](https://github.com/workpen/workpen/commit/b387fcb36375b20437f230d94d9d5f4ed5ba1bd3))

## [0.11.2](https://github.com/workpen/workpen/compare/v0.11.1...v0.11.2) (2026-11-27)


### Bug Fixes

* **wrap:** deny file-write-create on an existing create-files name ([#380](https://github.com/workpen/workpen/issues/380)) ([77e0765](https://github.com/workpen/workpen/commit/77e07651c59cd34c008a5769f2f586a8666d04d8))

## [0.11.1](https://github.com/workpen/workpen/compare/v0.11.0...v0.11.1) (2026-11-26)


### Bug Fixes

* **wrap:** keep created files when a file grant is skipped ([#374](https://github.com/workpen/workpen/issues/374)) ([88eb1be](https://github.com/workpen/workpen/commit/88eb1beb7243639fbdce99acaab66bb3a1f17f35)), closes [#368](https://github.com/workpen/workpen/issues/368)
* **wrap:** keep dest-deny on the workspace after read_only ([#376](https://github.com/workpen/workpen/issues/376)) ([de84771](https://github.com/workpen/workpen/commit/de847712855eab51a9c47411fab388873aa6386b))

## [0.11.0](https://github.com/workpen/workpen/compare/v0.10.0...v0.11.0) (2026-11-10)


### Features

* **wrap:** split file grants for create, skip, and read ([#365](https://github.com/workpen/workpen/issues/365)) ([d50bf85](https://github.com/workpen/workpen/commit/d50bf85ef264f813893ed86a566a25b6401b9cfd))


### Bug Fixes

* **cli:** name each dest-deny JSON kind ([#366](https://github.com/workpen/workpen/issues/366)) ([d0c3472](https://github.com/workpen/workpen/commit/d0c34723ffc194a9648ffbb844816bdf1cb4f6ee))
* pin the crates.io example at 0.10 ([#353](https://github.com/workpen/workpen/issues/353)) ([520e8af](https://github.com/workpen/workpen/commit/520e8afc1c1d872cfd5486ec3427dd3e9ae35af1))

## [0.10.0](https://github.com/workpen/workpen/compare/v0.9.0...v0.10.0) (2026-11-09)


### Features

* **wrap:** grant a one-file name that does not exist yet ([#351](https://github.com/workpen/workpen/issues/351)) ([ef830bd](https://github.com/workpen/workpen/commit/ef830bde1ddb97a0ef5ce7efa9c3fee1a2667572))

## [0.9.0](https://github.com/workpen/workpen/compare/v0.8.0...v0.9.0) (2026-11-09)


### Features

* **wrap:** grant one file without walking its parent ([#344](https://github.com/workpen/workpen/issues/344)) ([66f7e19](https://github.com/workpen/workpen/commit/66f7e19ce4030901abc7611cb8e86a4bf0904efc))


### Bug Fixes

* quiet skipped namespace ACE and keep Windows live cwd ([#346](https://github.com/workpen/workpen/issues/346)) ([a1ab407](https://github.com/workpen/workpen/commit/a1ab40707a271336ca153a4b4595055c7ecc9407))
* **wrap:** open a one-file grant through Linux parents ([#348](https://github.com/workpen/workpen/issues/348)) ([8b258a5](https://github.com/workpen/workpen/commit/8b258a597d34933a8e6a051ff3383250ccf811fc)), closes [#347](https://github.com/workpen/workpen/issues/347)

## [0.8.0](https://github.com/workpen/workpen/compare/v0.7.9...v0.8.0) (2026-11-07)


### Features

* **gc:** age-gc registered worktrees when a host opts in ([#336](https://github.com/workpen/workpen/issues/336)) ([16fc8c3](https://github.com/workpen/workpen/commit/16fc8c3c5a4ce21a7d631971400641e551558408)), closes [#329](https://github.com/workpen/workpen/issues/329)
* **wrap:** add a Windows re-exec jail with outbound network ([#338](https://github.com/workpen/workpen/issues/338)) ([4f48fd7](https://github.com/workpen/workpen/commit/4f48fd7a956dce6c6ce260f0964dc046cf280f2c))
* **wrap:** jail Windows reads, console, and re-exec ([#339](https://github.com/workpen/workpen/issues/339)) ([d19d990](https://github.com/workpen/workpen/commit/d19d990681091598e0317078b1f21c664402f2be))


### Bug Fixes

* **deny:** refuse workspace symlinks on run argv ([#341](https://github.com/workpen/workpen/issues/341)) ([d2cbf09](https://github.com/workpen/workpen/commit/d2cbf09845935e6db5a9177121501d292db86177))
* **wrap:** quiet jail success lines and correct dumpable docs ([#340](https://github.com/workpen/workpen/issues/340)) ([dae5c87](https://github.com/workpen/workpen/commit/dae5c873e9b6de66d5b6202e99da5d938fe7a77c))

## [0.7.9](https://github.com/workpen/workpen/compare/v0.7.8...v0.7.9) (2026-11-05)


### Bug Fixes

* age-gc only worktrees under the leftover directory ([#328](https://github.com/workpen/workpen/issues/328)) ([8c688e4](https://github.com/workpen/workpen/commit/8c688e440c9f5dc7315fbf10890bf1f881baaee2))
* **deny:** do not treat cargo coreutils as a hardlink sibling ([#325](https://github.com/workpen/workpen/issues/325)) ([5483903](https://github.com/workpen/workpen/commit/5483903c7440e1535fe07015109d0397deab6cab)), closes [#323](https://github.com/workpen/workpen/issues/323)
* refuse an unset --env name ([#327](https://github.com/workpen/workpen/issues/327)) ([1c43609](https://github.com/workpen/workpen/commit/1c436094f232e781e6a3592d542a8f2d33eaf31a))
* **wrap:** honor Command::env_clear on Windows ([#322](https://github.com/workpen/workpen/issues/322)) ([fc6f125](https://github.com/workpen/workpen/commit/fc6f125f37a39542f04ea5fb374d31aec3a998cc))

## [0.7.8](https://github.com/workpen/workpen/compare/v0.7.7...v0.7.8) (2026-10-23)


### Bug Fixes

* do not list every ignored file during gc ([#315](https://github.com/workpen/workpen/issues/315)) ([45aa0b4](https://github.com/workpen/workpen/commit/45aa0b489ad5d577362c168960a33d99480a3623))
* do not spin on a short pipe or rescan hardlink names ([#309](https://github.com/workpen/workpen/issues/309)) ([c6ec0df](https://github.com/workpen/workpen/commit/c6ec0dfa52d28eb9a8a4df4f2cd31458b139a5b9))
* honor --env-clear in the Windows child environment ([#314](https://github.com/workpen/workpen/issues/314)) ([3834ad6](https://github.com/workpen/workpen/commit/3834ad655796d335662005c6ae71142ec6f6e175))
* keep a timeout and a signal distinct from a failed spawn ([#313](https://github.com/workpen/workpen/issues/313)) ([70432db](https://github.com/workpen/workpen/commit/70432dbf6a11991b5092af3987a816da361dfad5))
* keep a verbatim reserved name inside its workspace ([#304](https://github.com/workpen/workpen/issues/304)) ([88aa886](https://github.com/workpen/workpen/commit/88aa8869d7964151e522a14c810f0ee698670066))
* keep deny matching bounded and honest on Windows ([#308](https://github.com/workpen/workpen/issues/308)) ([263b1d9](https://github.com/workpen/workpen/commit/263b1d99b51155103151ae5d9b1cf120ecd741ff))
* name agent.lock when init cannot create it ([#317](https://github.com/workpen/workpen/issues/317)) ([86b7b75](https://github.com/workpen/workpen/commit/86b7b756afa264e19f02b0d1420506f393ae8deb))
* reclaim a large build cache and a linked target directory ([#311](https://github.com/workpen/workpen/issues/311)) ([c2d3770](https://github.com/workpen/workpen/commit/c2d3770ded75ddd90ba9aab7a25b2d54b1d68d94))
* refuse a --read directory inside a writable root ([#316](https://github.com/workpen/workpen/issues/316)) ([461046d](https://github.com/workpen/workpen/commit/461046d44b4e5bd6b48aeb9832fd83ea7c67a162))
* refuse Windows reserved device names in check_dest ([#302](https://github.com/workpen/workpen/issues/302)) ([7edb7b6](https://github.com/workpen/workpen/commit/7edb7b6cbdd5bbc4bd73f872450ad96fbd92f06a))
* say escape for dotdot and keep explain on the real refusal ([#312](https://github.com/workpen/workpen/issues/312)) ([35ec4c3](https://github.com/workpen/workpen/commit/35ec4c3b14b6d15793288b05ef1c90860ca1fa8f))

## [0.7.7](https://github.com/workpen/workpen/compare/v0.7.6...v0.7.7) (2026-10-22)


### Bug Fixes

* dest-deny assignment values and refuse non-UTF-8 paths ([#299](https://github.com/workpen/workpen/issues/299)) ([c4ad815](https://github.com/workpen/workpen/commit/c4ad815cbaeb6000cee6aa9d65cc2fdadbe4ed9f))
* reject distrusted webpki intermediates ([#297](https://github.com/workpen/workpen/issues/297)) ([dbe8ab7](https://github.com/workpen/workpen/commit/dbe8ab7a9a51502d6ef4c5553f171be073b8fa26))
* why agrees with run on /dev/null and devices ([#300](https://github.com/workpen/workpen/issues/300)) ([6157414](https://github.com/workpen/workpen/commit/61574143738c6d0b3edbf06fafaeccc1af00414d))

## [0.7.6](https://github.com/workpen/workpen/compare/v0.7.5...v0.7.6) (2026-10-16)


### Bug Fixes

* count only worktrees gc did not remove ([#285](https://github.com/workpen/workpen/issues/285)) ([bfbc8a3](https://github.com/workpen/workpen/commit/bfbc8a31269cc915743f12c590ba1a28b35b896f))
* end a macOS pre-exec stop that never continues ([#290](https://github.com/workpen/workpen/issues/290)) ([3c9eeb0](https://github.com/workpen/workpen/commit/3c9eeb0e7c76e5ed4268699203381f3c8081fab1)), closes [#289](https://github.com/workpen/workpen/issues/289)
* format a policy refusal as JSON when --json is set ([#286](https://github.com/workpen/workpen/issues/286)) ([382cd55](https://github.com/workpen/workpen/commit/382cd55f06e1dea7a754f7e30e42478725fe348f))
* honor anchored deny globs and untrimmed roots ([#284](https://github.com/workpen/workpen/issues/284)) ([002abe7](https://github.com/workpen/workpen/commit/002abe75fc5cc050d0fff8af9e40e9bb253129ce))
* include the escaping path in JSON refusals ([#287](https://github.com/workpen/workpen/issues/287)) ([19f664b](https://github.com/workpen/workpen/commit/19f664bfc41086e9adecaccd434689a9cab1fcda))
* report a live macOS setsid orphan and commit each gc ref ([#282](https://github.com/workpen/workpen/issues/282)) ([53294e6](https://github.com/workpen/workpen/commit/53294e6d512056e6e14bb80e62efc98488eec7d8))
* update nono to 0.80.0 ([#278](https://github.com/workpen/workpen/issues/278)) ([1639e34](https://github.com/workpen/workpen/commit/1639e346c304360003104e34b857518073929c64))

## [0.7.5](https://github.com/workpen/workpen/compare/v0.7.4...v0.7.5) (2026-10-06)


### Bug Fixes

* close inherited fds at or above 65536 ([#265](https://github.com/workpen/workpen/issues/265)) ([ed63d93](https://github.com/workpen/workpen/commit/ed63d93a5b63c105604ae7618d67fdeb297afd46))
* continue a pre-exec SIGSTOP the reaper missed ([#270](https://github.com/workpen/workpen/issues/270)) ([079562d](https://github.com/workpen/workpen/commit/079562dd53119eeb543e9fcdea50c103e470629e))
* policy errors cite policy usage ([#268](https://github.com/workpen/workpen/issues/268)) ([7f28a26](https://github.com/workpen/workpen/commit/7f28a262282c100a79a2183d721d144b7c48fabe))
* recheck a live cwd immediately before age gc removes it ([#271](https://github.com/workpen/workpen/issues/271)) ([0fb55fc](https://github.com/workpen/workpen/commit/0fb55fc988e559e3b9c9428bc126caf76e3d2231))
* recheck worktree status before age gc removes it ([#267](https://github.com/workpen/workpen/issues/267)) ([fd3f842](https://github.com/workpen/workpen/commit/fd3f8425a4e34aa2d5847335c1ee7ed62ec8cfc9))
* stop a timeout when the stdout reader stalls ([#272](https://github.com/workpen/workpen/issues/272)) ([fd0c00f](https://github.com/workpen/workpen/commit/fd0c00ffe83f1b1198d102c1c39f6e3fcd368527))


### Performance Improvements

* probe worktree gc once per reclaim batch ([#269](https://github.com/workpen/workpen/issues/269)) ([6085cd3](https://github.com/workpen/workpen/commit/6085cd3974774733a82d135bb73d6d5ea715f962))

## [0.7.4](https://github.com/workpen/workpen/compare/v0.7.3...v0.7.4) (2026-10-05)


### Bug Fixes

* print policy usage for policy --help ([#262](https://github.com/workpen/workpen/issues/262)) ([2f9a595](https://github.com/workpen/workpen/commit/2f9a595703b50b631605be9a766e0de5c6db4c6d))

## [0.7.3](https://github.com/workpen/workpen/compare/v0.7.2...v0.7.3) (2026-10-04)


### Bug Fixes

* cloexec inherited fds up to the soft nofile limit ([#257](https://github.com/workpen/workpen/issues/257)) ([eaeccd1](https://github.com/workpen/workpen/commit/eaeccd13044536f7aca7da4ae353023b9d5be70d))
* drop inherited fds before the jailed command ([#256](https://github.com/workpen/workpen/issues/256)) ([79fa9cd](https://github.com/workpen/workpen/commit/79fa9cda6e5cf023eed1ce8a5da0bd19d8fa723c))
* name --read refusals and use policy exits ([#258](https://github.com/workpen/workpen/issues/258)) ([1f3f84b](https://github.com/workpen/workpen/commit/1f3f84bdc1eb0ea42bb1e9a15f81f677d5d48edd))
* pass the child exit code through on Windows ([#259](https://github.com/workpen/workpen/issues/259)) ([8943292](https://github.com/workpen/workpen/commit/8943292b8dcd11c1d8cf596e2f77a1ca13c58967))
* report a killed child as 128 plus the signal ([#260](https://github.com/workpen/workpen/issues/260)) ([a59b041](https://github.com/workpen/workpen/commit/a59b041e7b217e4c3a1f227b1c150baab4b14793))
* return a sendable pre-exec report ([#254](https://github.com/workpen/workpen/issues/254)) ([e14a97a](https://github.com/workpen/workpen/commit/e14a97a7ccf221115a3a3534df7c73a035c1812f)), closes [#253](https://github.com/workpen/workpen/issues/253)

## [0.7.2](https://github.com/workpen/workpen/compare/v0.7.1...v0.7.2) (2026-10-02)


### Bug Fixes

* do not report a zombie helper or follow an agent.lock symlink ([#251](https://github.com/workpen/workpen/issues/251)) ([b3c9183](https://github.com/workpen/workpen/commit/b3c91839fd6d4afdf2c0137e4136e0202a6de3b6))
* name the earliest deny glob as the hardlink sibling ([#248](https://github.com/workpen/workpen/issues/248)) ([8cee55b](https://github.com/workpen/workpen/commit/8cee55be397ee39af52e718a8846711def527733))
* reject a timeout that does not fit on the clock ([#252](https://github.com/workpen/workpen/issues/252)) ([53de2b1](https://github.com/workpen/workpen/commit/53de2b1d78689618e80bda1d609d57817309e26e))
* **wrap:** adopt a fast setsid grandchild and report it ([#246](https://github.com/workpen/workpen/issues/246)) ([c7c231d](https://github.com/workpen/workpen/commit/c7c231db83dd3b07c03618523606afd8889d0e3e)), closes [#245](https://github.com/workpen/workpen/issues/245) [#244](https://github.com/workpen/workpen/issues/244)

## [0.7.1](https://github.com/workpen/workpen/compare/v0.7.0...v0.7.1) (2026-10-02)


### Bug Fixes

* **wrap:** report descendants the reaper did not track ([#241](https://github.com/workpen/workpen/issues/241)) ([63d4f72](https://github.com/workpen/workpen/commit/63d4f725ff58c9661985bcd1f6308ef1c053a07c))

## [0.7.0](https://github.com/workpen/workpen/compare/v0.6.0...v0.7.0) (2026-10-01)


### Features

* **cli:** add workpen doctor ([#224](https://github.com/workpen/workpen/issues/224)) ([2c34be4](https://github.com/workpen/workpen/commit/2c34be4968b35f935a7a9bde6af8e7660d4a6ca4))
* **cli:** print the jail and add read, write, and net grants ([#219](https://github.com/workpen/workpen/issues/219)) ([124d7e4](https://github.com/workpen/workpen/commit/124d7e411fc2d1160a26753549c285f9b0dcd338))
* **cli:** scrub token-shaped env and add --env ([#216](https://github.com/workpen/workpen/issues/216)) ([8055887](https://github.com/workpen/workpen/commit/8055887cbdb754bd41de2ad591694bc45bf61989))
* ship macOS and arm64 release archives ([#218](https://github.com/workpen/workpen/issues/218)) ([9170646](https://github.com/workpen/workpen/commit/91706468ad21f80e53c6b018fa9f7809d4f71a47))


### Bug Fixes

* align Seatbelt templates, null device, and root-relative globs ([#215](https://github.com/workpen/workpen/issues/215)) ([28edd4f](https://github.com/workpen/workpen/commit/28edd4f2ae0e4bf30088a946941659b7c021af0e))
* **cli:** drop interpreter startup env from the child ([#229](https://github.com/workpen/workpen/issues/229)) ([37fb6ab](https://github.com/workpen/workpen/commit/37fb6ab3cedc20ed6ef5fbbec94be491124dc557))
* **cli:** emit JSON for home and filesystem-root refusals ([#222](https://github.com/workpen/workpen/issues/222)) ([adeb64d](https://github.com/workpen/workpen/commit/adeb64d19596fa607cd7bf0e3c409f8c013ebae3))
* **cli:** keep --root after the command for the child ([#228](https://github.com/workpen/workpen/issues/228)) ([0159126](https://github.com/workpen/workpen/commit/0159126d259451b4f4f2fc18a028576ffba0ace8))
* **cli:** name a missing flag value and lock JSON escapes ([#226](https://github.com/workpen/workpen/issues/226)) ([ef14fc0](https://github.com/workpen/workpen/commit/ef14fc0c7346ed9ebb10b176c6b3b26e4c272e32))
* **cli:** say when gc is not in a git repository ([#227](https://github.com/workpen/workpen/issues/227)) ([52f611b](https://github.com/workpen/workpen/commit/52f611b221b0e1a4afad1abde4af5ba7035b1e90))
* **cli:** separate version, policy, and missing-program exits ([#214](https://github.com/workpen/workpen/issues/214)) ([069ccbf](https://github.com/workpen/workpen/commit/069ccbf6c68a34e18e285621b1f9b281698a1bed))
* **deny:** deny files inside a denied directory ([#234](https://github.com/workpen/workpen/issues/234)) ([877a0d2](https://github.com/workpen/workpen/commit/877a0d213d9354a2c00ab71311af1b0342da0420))
* **guard:** allow a dangling symlink that stays in the workspace ([#231](https://github.com/workpen/workpen/issues/231)) ([8cdc3b4](https://github.com/workpen/workpen/commit/8cdc3b4b5479f62dd75ef06ec6d9d0a9f59e8468))
* **lock:** strip a UTF-8 BOM from agent.lock globs ([#232](https://github.com/workpen/workpen/issues/232)) ([0806ebb](https://github.com/workpen/workpen/commit/0806ebbcfe225eddbd7639cf932c97f01ac6fff9))
* **wrap:** deny network connect on dest-denied socket paths ([#230](https://github.com/workpen/workpen/issues/230)) ([ad9cf1a](https://github.com/workpen/workpen/commit/ad9cf1acbf3becbdb62426aea2b2f7399b7d90a3))
* **wrap:** stop grandchildren when the child exits ([#233](https://github.com/workpen/workpen/issues/233)) ([1e2e1e4](https://github.com/workpen/workpen/commit/1e2e1e4e69ba7a4f186949d45d1cec5f9282c990))
* **wrap:** stop setsid grandchildren when run returns ([#236](https://github.com/workpen/workpen/issues/236)) ([986d204](https://github.com/workpen/workpen/commit/986d2043101a0180ada24c8b3ec41bb75fe0212d))

## [0.6.0](https://github.com/workpen/workpen/compare/v0.5.0...v0.6.0) (2026-09-25)


### Features

* **cli:** print usage on --help ([#186](https://github.com/workpen/workpen/issues/186)) ([0043016](https://github.com/workpen/workpen/commit/004301629140d18207fdad49bbfd8bd0fb5e3e10))


### Bug Fixes

* **wrap:** dest-deny argv against command current_dir ([#184](https://github.com/workpen/workpen/issues/184)) ([fcb85aa](https://github.com/workpen/workpen/commit/fcb85aa6fae6ecbb6506853538f38c7eece179a8))

## [0.5.0](https://github.com/workpen/workpen/compare/v0.4.1...v0.5.0) (2026-09-20)


### Features

* **cli:** give workpen run --tty a Unix PTY ([#168](https://github.com/workpen/workpen/issues/168)) ([125cb69](https://github.com/workpen/workpen/commit/125cb69638219b8132fec7d1df83cef14a8f79dc))


### Bug Fixes

* **cli:** capture run child stdio so redirects outside --root work ([#157](https://github.com/workpen/workpen/issues/157)) ([56ea7a3](https://github.com/workpen/workpen/commit/56ea7a3619741bdd27f0ea43091b00515e99b66b))
* **cli:** EOF piped stdin on workpen run --tty ([#169](https://github.com/workpen/workpen/issues/169)) ([a4576c8](https://github.com/workpen/workpen/commit/a4576c84f783617d282ac8707357bccf1a81535a))
* **cli:** refuse run when Linux dest-deny remount is skipped ([#167](https://github.com/workpen/workpen/issues/167)) ([f8e08aa](https://github.com/workpen/workpen/commit/f8e08aa49c6bf5f6bae86788b7e29a77dd806e0e))
* **deny:** dest-deny clustered GNU glued short dests ([#166](https://github.com/workpen/workpen/issues/166)) ([5947a31](https://github.com/workpen/workpen/commit/5947a31ffc2a29a66a27bf62bb36c5daf3dfe736))
* **deny:** dest-deny GNU glued short dests ([#155](https://github.com/workpen/workpen/issues/155)) ([41cc45e](https://github.com/workpen/workpen/commit/41cc45e32a5c5247ffe486a5cb09557ae0102b21))
* **deny:** peel env -S after any argv prefix ([#154](https://github.com/workpen/workpen/issues/154)) ([419513d](https://github.com/workpen/workpen/commit/419513dfbc70c8e7e8a6e82f0c7dfd38fc37732e))
* **wrap:** dest-deny directories, remount stickiness, and e2e honesty ([#153](https://github.com/workpen/workpen/issues/153)) ([749308b](https://github.com/workpen/workpen/commit/749308bf85062804a3ad2475bfd5c4476991ecbd))
* **wrap:** dest-deny peel, remount/WFP apply signals, and jail leftovers ([#151](https://github.com/workpen/workpen/issues/151)) ([3779c83](https://github.com/workpen/workpen/commit/3779c836d234775b24f9b9e72bb83f644d1a1d33))
* **wrap:** drain capture pipes while waiting on run timeout ([#158](https://github.com/workpen/workpen/issues/158)) ([7a63171](https://github.com/workpen/workpen/commit/7a6317150e0f8dc7385500432b5c6bf2b43a3930))
* **wrap:** glob-only dest-deny walk for extra-root cache dirs ([#164](https://github.com/workpen/workpen/issues/164)) ([375c0fb](https://github.com/workpen/workpen/commit/375c0fbec516325d66b99364a7d91200ce53b0a4))
* **wrap:** glob-only dest-deny walk under extra-root cache dirs ([#165](https://github.com/workpen/workpen/issues/165)) ([d4cd23c](https://github.com/workpen/workpen/commit/d4cd23c424bd475465e052c61ef22c305fde3df9))
* **wrap:** grant /var/select so macOS sh -c is quiet ([#156](https://github.com/workpen/workpen/issues/156)) ([02093c8](https://github.com/workpen/workpen/commit/02093c8425835e9a604e8eb6d5a4f151b2255376))
* **wrap:** inherit stdin on Unix run_child_output ([#159](https://github.com/workpen/workpen/issues/159)) ([a51747a](https://github.com/workpen/workpen/commit/a51747afe132cf3a07dc40e7b10576b0453e3b43))
* **wrap:** keep drained stdout when run timeout fires ([#160](https://github.com/workpen/workpen/issues/160)) ([0fb0c9f](https://github.com/workpen/workpen/commit/0fb0c9fb0228a0cbdfce801f36dc528e70b60b08))
* **wrap:** occupy missing Linux dest-deny basenames on remount ([#170](https://github.com/workpen/workpen/issues/170)) ([8f1b2ee](https://github.com/workpen/workpen/commit/8f1b2ee3b255b8bd0aebd549bffd2941f295138f))
* **wrap:** skip hardlink scan in cache dest-deny walks ([#163](https://github.com/workpen/workpen/issues/163)) ([418d3ca](https://github.com/workpen/workpen/commit/418d3ca483f83201209d79696c44ad2f93e0e790))
* **wrap:** stream run stdout instead of an unbounded Vec ([#162](https://github.com/workpen/workpen/issues/162)) ([1ca0ceb](https://github.com/workpen/workpen/commit/1ca0cebbe896d7f281ef3a31f9f420dbc3298436)), closes [#161](https://github.com/workpen/workpen/issues/161)

## [0.4.1](https://github.com/workpen/workpen/compare/v0.4.0...v0.4.1) (2026-09-18)


### Bug Fixes

* classify host dest-deny extras and resolve gc --root ([#128](https://github.com/workpen/workpen/issues/128)) ([21e2ae2](https://github.com/workpen/workpen/commit/21e2ae23942062051a635df44c032b88dcddc157))
* honor agent.lock in gc and dest-deny pwsh stdin dash ([#129](https://github.com/workpen/workpen/issues/129)) ([bbd337f](https://github.com/workpen/workpen/commit/bbd337f800634b6b8b14a33c889ad372dcc4677c))
* **wrap:** dest-deny extra-root /tmp dest names ([#131](https://github.com/workpen/workpen/issues/131)) ([45a0e8c](https://github.com/workpen/workpen/commit/45a0e8c070ded75d4d445ae1a632e7c118a6db98))
* **wrap:** dest-deny extra-root dests in process_jail ([#130](https://github.com/workpen/workpen/issues/130)) ([fc16f82](https://github.com/workpen/workpen/commit/fc16f82e66b23e94add280f2c84a0a7a6300731e))
* **wrap:** dest-deny run_child argv and skip WFP without admin ([#126](https://github.com/workpen/workpen/issues/126)) ([33e4c36](https://github.com/workpen/workpen/commit/33e4c363a74f5f6f3c13e247fce2b9f86d07b184)), closes [#122](https://github.com/workpen/workpen/issues/122) [#123](https://github.com/workpen/workpen/issues/123) [#124](https://github.com/workpen/workpen/issues/124)
* **wrap:** fail closed on Linux dest-deny remount errors ([#125](https://github.com/workpen/workpen/issues/125)) ([d76d67a](https://github.com/workpen/workpen/commit/d76d67a5f87047dc3edba40c9f65b9165506d7e5))

## [0.4.0](https://github.com/workpen/workpen/compare/v0.3.0...v0.4.0) (2026-09-14)


### Features

* **cli:** bound workpen run with --timeout ([#121](https://github.com/workpen/workpen/issues/121)) ([1a86223](https://github.com/workpen/workpen/commit/1a86223a22aa7e07846b38c0a9ea3c036360c7da))
* **deny:** dest-deny PowerShell EncodedCommand bodies ([#111](https://github.com/workpen/workpen/issues/111)) ([7cde051](https://github.com/workpen/workpen/commit/7cde0513ec8969d780e194a23e32a99a35949b39)), closes [#109](https://github.com/workpen/workpen/issues/109)
* **wrap:** add run_child_timeout ([#115](https://github.com/workpen/workpen/issues/115)) ([ddb60d3](https://github.com/workpen/workpen/commit/ddb60d394339b91d75361045ad71b43e289e7051)), closes [#110](https://github.com/workpen/workpen/issues/110)
* **wrap:** deny Windows run_child sockets via helper and AppContainer ([#117](https://github.com/workpen/workpen/issues/117)) ([813f25c](https://github.com/workpen/workpen/commit/813f25cb1686ab671ff00af30efbae4429f7330f))
* **wrap:** inherit or grant Windows run_child stdio ([#116](https://github.com/workpen/workpen/issues/116)) ([d76a756](https://github.com/workpen/workpen/commit/d76a756e813d1f7a8c9fd8ee14b5088cd7c9ba5d))
* **wrap:** merge agent.lock into process_jail dest-deny ([#114](https://github.com/workpen/workpen/issues/114)) ([4b90657](https://github.com/workpen/workpen/commit/4b90657d9dd05ab3614054da5f8bd13fa38affd6)), closes [#108](https://github.com/workpen/workpen/issues/108)


### Bug Fixes

* **deny:** peel cmd/pwsh flags and keep Windows dest-deny ACEs ([#118](https://github.com/workpen/workpen/issues/118)) ([2a9b7f9](https://github.com/workpen/workpen/commit/2a9b7f993947e076545cdee6ca9d36849b0d69e8))
* **deny:** peel pwsh -en, -File, --switch, -cwa, and EncodedArguments ([#119](https://github.com/workpen/workpen/issues/119)) ([26822b2](https://github.com/workpen/workpen/commit/26822b205e3ce23abb11fd999f86edb5bbdefa1c))
* **gc:** do not let dry-run refresh last-used ([#120](https://github.com/workpen/workpen/issues/120)) ([c59241f](https://github.com/workpen/workpen/commit/c59241f5d428a56957b973c6b41200e0104e5f8d))

## [0.3.0](https://github.com/workpen/workpen/compare/v0.2.0...v0.3.0) (2026-09-14)


### Features

* **deny:** dest-deny cmd/powershell bodies after wrappers ([#106](https://github.com/workpen/workpen/issues/106)) ([2ef2e4f](https://github.com/workpen/workpen/commit/2ef2e4f3e2640588d2e9504321ca9c5ed839f826))
* **guard:** refuse HOME extra-root and dest-deny nested env ([#105](https://github.com/workpen/workpen/issues/105)) ([215daa7](https://github.com/workpen/workpen/commit/215daa711a6908886e1a96b186cc9c4993e1fda6))
* optional agent.lock extra dest-deny names ([#101](https://github.com/workpen/workpen/issues/101)) ([e61dd68](https://github.com/workpen/workpen/commit/e61dd6832abe8a7b334dc8761a9b4b46e28db531)), closes [#96](https://github.com/workpen/workpen/issues/96)
* **wrap:** dest-deny .env created after jail start ([#104](https://github.com/workpen/workpen/issues/104)) ([8bc48a5](https://github.com/workpen/workpen/commit/8bc48a5562817c76a2b71da5889d6c5cf908314c))
* **wrap:** fail-closed run_child, refuse HOME, prove net ([#98](https://github.com/workpen/workpen/issues/98)) ([9856a97](https://github.com/workpen/workpen/commit/9856a9750ac92b4d38b3e9fc4f18c0a05c96bed6))
* **wrap:** KernelPolicy dest-deny list for in-tree secrets ([#99](https://github.com/workpen/workpen/issues/99)) ([258685b](https://github.com/workpen/workpen/commit/258685b4e5f7b0f38d05864ef93a75e0cacff111)), closes [#91](https://github.com/workpen/workpen/issues/91)
* **wrap:** Linux remount dest-deny of workspace secrets ([#102](https://github.com/workpen/workpen/issues/102)) ([2b140d0](https://github.com/workpen/workpen/commit/2b140d08c4cb6bdb54b441c7f9b2f535bf062d3b))
* **wrap:** macOS Seatbelt dest-deny of workspace secrets ([#100](https://github.com/workpen/workpen/issues/100)) ([c4ebb1c](https://github.com/workpen/workpen/commit/c4ebb1ca57f48ae045cd9b93707ae6efbb7acc31)), closes [#93](https://github.com/workpen/workpen/issues/93)
* **wrap:** Windows read dest-deny of workspace secrets ([#103](https://github.com/workpen/workpen/issues/103)) ([b13bfc4](https://github.com/workpen/workpen/commit/b13bfc453438c46cf738e3ff2b95f96d7ec77bee))


### Bug Fixes

* **cli:** resolve extra-root from cwd and dest-deny env leftovers ([#85](https://github.com/workpen/workpen/issues/85)) ([8f3007c](https://github.com/workpen/workpen/commit/8f3007ca7699dc6408aa2710c1bd6bc6f03573ca))
* **wrap:** noprofile and dest-deny env after timeout and inside -c ([#87](https://github.com/workpen/workpen/issues/87)) ([36b29cf](https://github.com/workpen/workpen/commit/36b29cfd3b3d7b52894a467a34c1d3686a6fd389))

## [0.2.0](https://github.com/workpen/workpen/compare/v0.1.0...v0.2.0) (2026-09-13)


### Features

* cheap DenyPolicy clone and dest display helper ([#34](https://github.com/workpen/workpen/issues/34)) ([228a09d](https://github.com/workpen/workpen/commit/228a09d9c9d8603e44858f283a874f7017ab9a4c)), closes [#21](https://github.com/workpen/workpen/issues/21) [#23](https://github.com/workpen/workpen/issues/23)
* child pre_exec jail apply and extra system grants ([#9](https://github.com/workpen/workpen/issues/9)) ([6eb05d7](https://github.com/workpen/workpen/commit/6eb05d74b144f900020de65d7ae533b45b08900d)), closes [#8](https://github.com/workpen/workpen/issues/8)
* DenyPolicy::from_arc for session glob slots ([#41](https://github.com/workpen/workpen/issues/41)) ([fd0dc8a](https://github.com/workpen/workpen/commit/fd0dc8ae3c463404d4e59a116aa4786145bd8a23)), closes [#40](https://github.com/workpen/workpen/issues/40)
* dest-deny check_dest and verify_post_open ([#11](https://github.com/workpen/workpen/issues/11)) ([e0e27e7](https://github.com/workpen/workpen/commit/e0e27e72990558685b0c5497f40e9b447205d450)), closes [#10](https://github.com/workpen/workpen/issues/10)
* leftover GC leftover_dir, saved refs, and run_gc ([#13](https://github.com/workpen/workpen/issues/13)) ([b8dbafe](https://github.com/workpen/workpen/commit/b8dbafefe3867f6feec6b5ac61ee00012ac76b43)), closes [#12](https://github.com/workpen/workpen/issues/12)
* PathGuard policy, check_path_entry, and resolve_extra_root ([#16](https://github.com/workpen/workpen/issues/16)) ([6b4c145](https://github.com/workpen/workpen/commit/6b4c145aeabc8a9938890a84daf5145f9edd357f))
* public remove_explicit and worktree_last_used ([#33](https://github.com/workpen/workpen/issues/33)) ([8fdc649](https://github.com/workpen/workpen/commit/8fdc6498b63b9090f3283b07ba61bde86226df6d)), closes [#20](https://github.com/workpen/workpen/issues/20)
* **wrap:** harden run_child bash flags, env scrub, and fail-closed tests ([#80](https://github.com/workpen/workpen/issues/80)) ([696898d](https://github.com/workpen/workpen/commit/696898dadc65a0af1d8d1f3d11cea68990ff609f))
* **wrap:** jail Windows workpen run with a write-restricted token ([#76](https://github.com/workpen/workpen/issues/76)) ([7324543](https://github.com/workpen/workpen/commit/7324543b49c8d88c9ac2d75949a96c719b5658f8)), closes [#75](https://github.com/workpen/workpen/issues/75)


### Bug Fixes

* argv dest-deny uses classify for hardlink tokens ([#30](https://github.com/workpen/workpen/issues/30)) ([a56b3bc](https://github.com/workpen/workpen/commit/a56b3bc395f06b09ca6d5efad02bbf230d57ba48)), closes [#18](https://github.com/workpen/workpen/issues/18)
* **cli:** canonicalize why --root like run ([#73](https://github.com/workpen/workpen/issues/73)) ([ff5753b](https://github.com/workpen/workpen/commit/ff5753b451b44eacd0e958fb4d0f9df728e61c17))
* **deny:** dest-deny -uc clusters and infix redirects ([#83](https://github.com/workpen/workpen/issues/83)) ([0d48b2f](https://github.com/workpen/workpen/commit/0d48b2ff26e4ad1cb3b1f6f74950426de81dd539))
* **deny:** dest-deny attached -lc script bodies ([#84](https://github.com/workpen/workpen/issues/84)) ([b4e2276](https://github.com/workpen/workpen/commit/b4e22765c86849db3ef29e2185fb07de9395543b))
* **deny:** dest-deny clustered shell -c and why extra paths ([#81](https://github.com/workpen/workpen/issues/81)) ([c7a09ff](https://github.com/workpen/workpen/commit/c7a09ff500764ec6101066a12d79d9a8196ca6a0))
* **deny:** fail-closed Windows hardlink when names &lt; nlink ([#74](https://github.com/workpen/workpen/issues/74)) ([83a83fa](https://github.com/workpen/workpen/commit/83a83fa3cd08c3a184f699585b4f5f876698e13a))
* dest-deny fixtures, check_dest NUL/special, junction test ([#46](https://github.com/workpen/workpen/issues/46)) ([cf8c425](https://github.com/workpen/workpen/commit/cf8c425253312cd72b47de231168c10a8e804ac1)), closes [#42](https://github.com/workpen/workpen/issues/42) [#43](https://github.com/workpen/workpen/issues/43) [#44](https://github.com/workpen/workpen/issues/44)
* dest-deny hardlink when canonicalize fails ([#28](https://github.com/workpen/workpen/issues/28)) ([5851838](https://github.com/workpen/workpen/commit/5851838a5aec6e833e0e3bb077fa9792a6ba687d)), closes [#17](https://github.com/workpen/workpen/issues/17) [#24](https://github.com/workpen/workpen/issues/24)
* **dest-deny:** fail-closed argv, cache walks, and leftover GC ([#69](https://github.com/workpen/workpen/issues/69)) ([1807cdf](https://github.com/workpen/workpen/commit/1807cdf2c9bf24b0e64c1b6e2e0b468f8120f5dd))
* **dest-deny:** fail-closed CLI dest-deny and leftover GC ([#54](https://github.com/workpen/workpen/issues/54)) ([0060e04](https://github.com/workpen/workpen/commit/0060e04cd6fb907dafded94840b7840138867fb6))
* **dest-deny:** name matching glob or hardlink sibling ([#70](https://github.com/workpen/workpen/issues/70)) ([421d7fb](https://github.com/workpen/workpen/commit/421d7fbeb6191d24d211fed5cf468932c2319c91)), closes [#68](https://github.com/workpen/workpen/issues/68)
* **dest-deny:** refuse directory reads and lock device fixture ([#53](https://github.com/workpen/workpen/issues/53)) ([fc0ae97](https://github.com/workpen/workpen/commit/fc0ae97329b4d854172c1b1a9f3a912620499879)), closes [#51](https://github.com/workpen/workpen/issues/51) [#52](https://github.com/workpen/workpen/issues/52)
* do not dest-deny Unix directories as hardlink siblings ([#27](https://github.com/workpen/workpen/issues/27)) ([cc11dac](https://github.com/workpen/workpen/commit/cc11dac8c841945927778476504391a929bc9d56)), closes [#22](https://github.com/workpen/workpen/issues/22)
* extra dest-deny globs can match env templates ([#29](https://github.com/workpen/workpen/issues/29)) ([6363fa7](https://github.com/workpen/workpen/commit/6363fa7854e72ee30fa4bad937f50f703c309968)), closes [#19](https://github.com/workpen/workpen/issues/19)
* **gc:** discover common dir, honor force, scrub GIT_* ([#45](https://github.com/workpen/workpen/issues/45)) ([2fe4906](https://github.com/workpen/workpen/commit/2fe490685f5c06fc984b450d391567b27e150cfe)), closes [#37](https://github.com/workpen/workpen/issues/37) [#38](https://github.com/workpen/workpen/issues/38) [#39](https://github.com/workpen/workpen/issues/39)
* **gc:** honest leftover unique-work and CLI flag parse ([#58](https://github.com/workpen/workpen/issues/58)) ([af69c34](https://github.com/workpen/workpen/commit/af69c34727a09026d75fc7e92d49a7c03d67a406))
* **gc:** keep cache-dir secrets, live-cwd rm, and explain dest-deny ([#59](https://github.com/workpen/workpen/issues/59)) ([bd9609b](https://github.com/workpen/workpen/commit/bd9609bc032f094533565521dd32062b494bb616))
* leftover without .git is NotAGitDir ([#32](https://github.com/workpen/workpen/issues/32)) ([aa0078c](https://github.com/workpen/workpen/commit/aa0078cacadccd370ba4945751a2dd8f45f0f368)), closes [#25](https://github.com/workpen/workpen/issues/25)
* **path-guard:** deny broken out-of-tree symlinks and grant presented extra-roots ([#72](https://github.com/workpen/workpen/issues/72)) ([8d74531](https://github.com/workpen/workpen/commit/8d745319ab453f7c61a5de7fcaa358dc8cd8e375))

## [0.1.0](https://github.com/workpen/workpen/compare/v0.0.1...v0.1.0) (2026-09-10)


### Features

* implement dest-deny predicate ([#2](https://github.com/workpen/workpen/issues/2)) ([40cf40d](https://github.com/workpen/workpen/commit/40cf40dbeedd0b2412deb7767c9567b8d0c7e3de))
* PathGuard, leftover GC, and workpen CLI ([#4](https://github.com/workpen/workpen/issues/4)) ([36c15fa](https://github.com/workpen/workpen/commit/36c15fa6c89e46f5267244704d7dd0a9438232e3))
* pin nono 0.76 and raise MSRV to 1.95 ([#7](https://github.com/workpen/workpen/issues/7)) ([0f1a974](https://github.com/workpen/workpen/commit/0f1a97474bdab36f003bc62a97c6f3a2f6b6c24d))
