# ServerKeel End User License Agreement (Free edition)

*Draft for legal review. Last updated: December 5, 2026.*

This agreement is between you and D&S Tech LLC ("we", "us"), 89 Spruce St, Paterson, NJ 07501, United States.
It covers the ServerKeel console software distributed as Docker images (`ghcr.io/denny-bold/fleet-panel`
and `ghcr.io/denny-bold/fleet-gateway`, the "Software"). The source code in this repository (the agent,
protocol, license check and deploy scripts) is under the MIT license in [LICENSE](LICENSE), not this agreement.

By installing or using the Software you agree to these terms.

## 1. Free edition

Without a license key, the Software runs as the Free edition. We grant you a free, non-exclusive,
non-transferable, revocable license to install and use the Free edition, for personal or commercial
purposes, to manage the number of servers the Free edition allows (currently one).

## 2. Paid plans

More servers, more users and the features marked "Pro" require a paid license key from
[store.serverkeel.com](https://store.serverkeel.com). Paid licenses are governed by the
[ServerKeel License Agreement](https://serverkeel.com/license/) and your order.

## 3. What you may not do

You may not:

- remove, bypass or alter the license checks, or use the Software beyond what your license allows;
- reverse engineer, decompile or disassemble the Software, except where the law allows it despite this term;
- sell, rent, sublicense or redistribute the Software or modified copies of it;
- offer the Software to third parties as a hosted or managed service on our behalf, or under our name.

## 4. Your data

The Software runs on your own infrastructure. Your servers' data stays there. Once a day the console
checks in with our license server and sends the license ID, a hash of the key, a random install ID,
the console's address and version and the number of servers, nothing else. You can turn the check-in
off (see the docs); the Free edition then no longer receives automatic agent and App Store updates.

## 5. Updates and support

We may release updates to the Free edition, and change what it includes, at any time. The Free edition
comes without support; community help is available through GitHub issues.

## 6. No warranty

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. YOU ARE RESPONSIBLE FOR
BACKUPS OF YOUR SYSTEMS AND DATA.

## 7. Limitation of liability

TO THE EXTENT THE LAW ALLOWS, WE ARE NOT LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL
OR PUNITIVE DAMAGES, OR LOSS OF DATA, PROFITS OR REVENUE, ARISING FROM THE SOFTWARE. OUR TOTAL
LIABILITY FOR THE FREE EDITION IS LIMITED TO US$50.

## 8. Ending this agreement

You may stop using the Software at any time. This license ends automatically if you break these terms.
When it ends, stop using the Software and delete your copies of it.

## 9. Law

This agreement is governed by the laws of the State of New Jersey, United States, without regard to
its conflict of laws rules.

Questions: licenses@serverkeel.com
