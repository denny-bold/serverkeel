# ServerKeel Free Edition Terms

*Last updated: December 7, 2026. Draft: to be reviewed by a New Jersey-licensed attorney before it is relied on.*

These terms are between **D&S Tech LLC**, 89 Spruce Street, Paterson, New Jersey 07501, USA ("we", "us"),
and the person or organization that installs or uses the ServerKeel Free edition ("you"). If you accept them
for an organization, you confirm that you have authority to bind it.

## 1. What these terms cover

The **Software** means the ServerKeel console and gateway distributed as Docker images
(`ghcr.io/denny-bold/fleet-panel` and `ghcr.io/denny-bold/fleet-gateway`) and run without a paid license key.

The source code published in this repository (the agent in `agent/`, `protocol/`, `license/go/` and the scripts
in `deploy/`) is licensed under the MIT License in [LICENSE](LICENSE), not under these terms. Nothing in these
terms limits your rights under that license.

## 2. The ServerKeel License Agreement applies

The [ServerKeel License Agreement](https://serverkeel.com/license/) (the "Agreement") applies to the Software
as if you had a license, with these changes:

- the Free edition is your license type, and its key is the Free key built into the Software;
- sections of the Agreement about fees, taxes, renewals, refunds, the limited warranty and support do not apply;
- where these terms and the Agreement differ, these terms win.

## 3. License grant

We grant you a free, non-exclusive, non-transferable, non-sublicensable license to install and use the
Software, for personal or commercial purposes, on infrastructure you control, to manage **one Managed Server**
(a server, virtual machine or container the console manages). The Software enforces this limit. More servers,
more users and the features marked "Pro" need a paid license key from
[store.serverkeel.com](https://store.serverkeel.com).

We may change what the Free edition includes, or stop offering it, at any time. Copies already installed keep
working under these terms until they end under section 10.

## 4. Restrictions

You may not:

- remove, bypass or tamper with the license check or its limits, or help anyone else do so;
- reverse engineer, decompile or disassemble the Software, except to the extent the law allows it despite this
  restriction, or a third-party license for a component gives you that right;
- sell, rent, lease, sublicense or redistribute the Software or modified copies of it;
- provide the Software to others as a hosted or managed service;
- remove our copyright, trademark or license notices.

## 5. Third-party software

The Software contains open-source components (for example Laravel, PHP, Caddy and Alpine Linux packages)
that are licensed under their own terms. Those terms govern those components, and nothing in these terms
restricts rights they give you. A list is available on request at licenses@serverkeel.com.

## 6. Trademarks

"ServerKeel" and our logos are our trademarks. These terms don't give you any right to use them, except to
say truthfully that you use ServerKeel.

## 7. Your data and the check-in

The Software runs on your infrastructure and your servers' data stays there. Once a day it checks in with our
license server, sending only the license ID, a hash of the key, a random installation ID, the console's
address and version, and the number of servers, so it can receive agent releases and App Store updates.
Crash reports and usage statistics are sent only if you turn them on. Our
[privacy notice](https://serverkeel.com/privacy/) explains what we do with this information. You can turn the
check-in off; the Software then no longer receives updates on its own.

## 8. No warranty

THE SOFTWARE IS PROVIDED FREE OF CHARGE, "AS IS" AND "AS AVAILABLE", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING THE IMPLIED WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, TITLE AND
NON-INFRINGEMENT. WE DON'T WARRANT THAT THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE. THE SOFTWARE RUNS
COMMANDS ON YOUR SERVERS; YOU ARE RESPONSIBLE FOR HOW YOU USE IT AND FOR BACKING UP YOUR SYSTEMS AND DATA.
The Free edition comes without support; you can report problems through GitHub issues.

## 9. Limitation of liability

TO THE FULLEST EXTENT PERMITTED BY LAW, WE WILL NOT BE LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL,
CONSEQUENTIAL, EXEMPLARY OR PUNITIVE DAMAGES, OR FOR LOST DATA, PROFITS, REVENUE OR BUSINESS INTERRUPTION,
ARISING OUT OF OR RELATING TO THE SOFTWARE, EVEN IF WE WERE TOLD THEY WERE POSSIBLE. OUR TOTAL LIABILITY FOR
ALL CLAIMS RELATING TO THE FREE EDITION IS LIMITED TO US $50.

## 10. Term and termination

These terms apply from when you first install or use the Software until they end. You can end them by
uninstalling the Software. They end automatically if you break section 3 or 4. When they end, stop using the
Software and delete your copies. Sections 4 to 9, 11 and 12 survive.

## 11. Export and government use

You will comply with US export control and sanctions laws, and you won't use or provide the Software in or to
a country, person or end use those laws prohibit. The Software is "commercial computer software" licensed to
US government users only under these terms (FAR 12.212, DFARS 227.7202).

## 12. General

New Jersey law governs these terms, without regard to its conflict-of-laws rules, and the state and federal
courts located in New Jersey have exclusive jurisdiction, unless the law of your place of residence requires
otherwise. If a provision is held unenforceable, it is limited to the minimum extent needed and the rest stays
in effect. We may update these terms; the version in effect when you install or update the Software applies
to that copy. These terms and the Agreement are the entire agreement about the Free edition. You may not
assign them; we may assign them with our business.

Questions: licenses@serverkeel.com
