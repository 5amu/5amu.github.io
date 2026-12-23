---
title: "2Shell, 4Shell, 2Root: A Scorecard for 2026's Named Vulnerabilities"
description: "Ten vulnerabilities shipped with a nickname in the second half of 2026. I checked each one against the same questions: what it needs, what the attacker gets, and whether anyone was caught using it. Three earned the name, three were real but narrow, and four were inflated."
categories:
  - research
  - cve
  - blue
image: /assets/img/named-vulns-icon.png
---
I wrote a security advisory for [PHP4Conf2Shell4Root2Own](https://php4conf2shell4root2own.win/). It is tracked as CVE-2026-PEBKAC and scores a 10.0. The affected component is "Non-default human" and it is "wormable via group chat". None of it is real. I built the page to make fun of a habit our industry picked up this year, which is giving every bug a name, a logo and a domain.

The template comes from React2Shell (CVE-2025-55182), disclosed in December 2025. That one deserved the attention. It took one request, scored a 10.0, and was being exploited within days. In the second half of 2026 the suffix came back as wp2shell, Plex2Shell, PHP2Shell, Node2Shell, Java4Shell, NGINX2Root and Ruby2Shell, along with a few that skipped the pattern, like sshole, NemesIIS and IIS2Bleed.

I lead red team and vulnerability management at my day job, so I read these from both sides. The red teamer wants to know if the exploit works. The person who owns the patching queue wants to know if tonight is ruined. A name answers neither question, so here is how each of the ten held up.

## The questions

I ask the same things every time a named bug lands.

1. **Does it work on a default install?** A precondition in the advisory is the first thing the landing page leaves out.
2. **Is there an exploit that works outside the author's lab?** A crash is not a shell, and a shell on one build is not a shell on yours.
3. **What does the attacker get?** A worker process, an admin token and root are three different incidents.
4. **Has anyone been caught using it, and how fast?** CISA's Known Exploited Vulnerabilities (KEV) catalog and honeypot reports answer this better than a CVSS score.
5. **How much of it do I expose?** Only you can answer this one, and it decides more than the other four.

## The scorecard

![The ten named vulnerabilities of late 2026 sorted into three columns. Justified: wp2shell, Plex2Shell, NemesIIS. Real but narrow: PHP2Shell, Node2Shell, sshole. Inflated: NGINX2Root, Java4Shell, Ruby2Shell, IIS2Bleed.](/assets/img/named-vulns-scorecard.png)

| Name | Product, disclosed | What it needs | Seen exploited | Verdict |
|---|---|---|---|---|
| wp2shell | WordPress core, Jul 17 | Nothing. A stock 6.9 or 7.0 install | Yes, within days | Justified |
| Plex2Shell | Plex Media Server, Oct 16 | A server left unpatched since August | Yes, the next day. In KEV | Justified |
| NemesIIS | ASP.NET on IIS, Dec 8 | One GET to a default site | Yes, the next morning. In KEV | Justified |
| PHP2Shell | PHP, Oct 21 | Proven on Apache mod_php only | Yes, in KEV. Mostly one appliance | Real but narrow |
| Node2Shell | Brotli decoder, Oct 21 | An app that decompresses Brotli the attacker supplies | Yes according to CISA, no details | Real but narrow |
| sshole | OpenSSH on musl, Nov 5 | No PAM, password logins and two specific account types | Yes, in KEV | Real but narrow |
| NGINX2Root | nginx HTTP/2, Nov 18 | About 128 GB of traffic and a specific CPU. Root needs a second bug | No | Inflated |
| Java4Shell | OpenJDK, Nov 17 | An AVX-512 CPU, heap grooming and a memory leak | No | Inflated |
| Ruby2Shell | Ruby, Nov 18 | Non-UTF-8 input that reaches a case conversion | No | Inflated |
| IIS2Bleed | Windows HTTP.sys, Dec 8 | HTTP/2 or HTTP/3 to the origin and an explicit `machineKey` | Attempts only | Inflated, so far |

Everything here is as of December 23, 2026. KEV entries and exploit reliability change, so check before you quote me.

## Justified

**wp2shell** chains a REST API route confusion (CVE-2026-63030) with a SQL injection (CVE-2026-60137). [Tenable's FAQ](https://tenable.com/blog/wp2shell-cve-2026-63030-cve-2026-60137-frequently-asked-questions-about-remote-code-execution) says an anonymous attacker can run it against a default installation with no plugins. Proofs of concept were on GitHub within hours of the July 17 release, and by that Sunday [Hexastrike was already doing incident response](https://www.securityweek.com/wp2shell-wordpress-vulnerabilities-exploited-in-the-wild/amp/). WordPress.org also forced auto-updates on sites running the affected versions.

**Plex2Shell** is four CVEs that take an attacker from an unauthenticated request to the owner's admin token and then to code execution. The researcher reported them on July 27 and Plex shipped the fix on August 4. The technical details came out on October 16, and [BleepingComputer reported attacks the following day](https://www.bleepingcomputer.com/news/security/cisa-hackers-chain-plex-flaws-in-plex2shell-attacks-to-breach-servers/). The name was fair. The patch was also ten weeks old, so this one is a story about update habits more than about the bug.

**NemesIIS** (CVE-2026-142748) is the strongest entry on the list and it does not even use the suffix. A single unauthenticated GET runs code on IIS with classic ASP.NET, and watchTowr found that default configurations are exposed. Microsoft patched it on December 8. [watchTowr's timeline](https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/) has a nuclei template at 07:36 UTC on December 9, the first attack on their sensors at 07:50 and confirmed code execution on a honeypot at 11:20. [Etherscan later disclosed](https://thehackernews.com/2026/12/etherscan-says-attackers-exploited.html) that someone had accessed some of its web servers between December 9 and 11.

## Real but narrow

**PHP2Shell** (CVE-2026-109618 and CVE-2026-109619) is unauthenticated remote code execution in PHP itself, rated 9.2. PHP's own [post to oss-security](https://openwall.com/lists/oss-security/2026/10/21/6) is more careful than the coverage was. Remote code execution was demonstrated against Apache mod_php. For PHP-FPM, source analysis suggests it is vulnerable, but nobody had shown a complete exploit. CISA added both CVEs to KEV on October 26, so the exploitation is real. [Unit 42 found it](https://unit42.paloaltonetworks.com/cve-2026-109618-cve-2026-109619/) on PAN-OS management interfaces exposed to the internet, chained with a Linux kernel bug to reach root, on about 0.02% of its installed base. The same brief counts 22.6 million "potentially vulnerable" exposed instances, and it records that Unit 42 retracted an earlier claim tying an attack on a European government agency to these CVEs. [Tenable's review](https://www.tenable.com/blog/marketed-vulnerability-disclosure-vs-reality) says the heaviest exploitation was against those Palo Alto devices, and that the first confirmed code execution anywhere came from a honeypot built to be an easy target. Patch it, starting with mod_php and with any appliance that runs PHP in its admin panel.

**Node2Shell** also goes by HTTP2Shell and Brotli2Shell, three names for the single CVE-2026-111497. The bug is an out-of-bounds write in Google's Brotli decoder. According to [Rapid7](https://rapid7.com/blog/post/etr-cve-2026-111497-critical-out-of-bounds-write-in-the-node-js-brotli-decoder), Node.js rated it High while Google scored it 9.2, and it only matters where an application decompresses Brotli data that the attacker supplies. CISA added it to KEV on October 27 without saying who was hit or how. The hard part was inventory. Brotli is bundled into Node.js, Bun, Python packages, .NET and Envoy, and every container image with a copy needed a rebuild.

**sshole** (CVE-2026-123158) is an OpenSSH password bypass with [a long list of conditions](https://www.getastra.com/blog/security-advisory/sshole-cve-2026-123158/). The system must use musl without PAM, allow password logins, and have one account with `*` as its password field plus another with a `$5$` or `$6$` hash. That describes Alpine, OpenWrt and some embedded builds. CISA added it to KEV on November 9. If you run Alpine hosts with password SSH, it was an emergency. If everything you own is glibc with PAM, it was a five-minute read.

## Inflated

**NGINX2Root** (CVE-2026-123007 and four more) has the biggest gap between name and bug. [CyberScoop's numbers](https://cyberscoop.com/nginx-critical-vulnerabilities-exploits) for Rapid7's exploit are about 128 GB of HTTP/2 traffic per attempt, 17 minutes on a 1 Gbps link, and no chance below roughly 300 Mbps because nginx closes the connection after an hour. It depends on a memory-copy routine that glibc only selects on CPUs with certain AVX-512 features, and it lands as the nginx worker. The "root" comes from Xint chaining it with a separate, unpatched Linux kernel bug whose details [it has not published](https://www.hardened.news/p/nginx-http-2-flaw-cve-2026-123007-fixes-are-out-a-public-exploit-exists-and-no-attacks-are-reported). Xint also counted 98.9% of 11.94 million nginx hosts on an affected version, which measures version strings and says nothing about HTTP/2 or backported fixes. I found no report of an attack. A second team published the same CVE as NGINX2Shell two days later.

**Java4Shell** (CVE-2026-114938) borrows its name from Log4Shell, which was one string in a log line. This one is a heap overflow in OpenJDK's Base64 decoder that [only exists on CPUs with AVX-512 VBMI](https://helpnetsecurity.com/2026/11/18/java4shell-openjdk-vulnerability-cve-2026-114938). Crashing a JVM with it is easy, so treat it as a denial-of-service bug and patch on that basis. Code execution needs heap grooming and a separate memory leak. Oracle scored it 8.1 and the researchers who named it scored it 9.2. They kept their exploit chains private, and I found no report of an attack.

**Ruby2Shell** (CVE-2026-132825) is a one-byte heap overflow in string case conversion for legacy encodings such as ISO-8859-1. The application has to accept input in one of those encodings and then change its case. UTF-8 is Ruby's default and is not affected. The CVE record scores it 7.4, and again I found no report of an attack. [OX Security's writeup](https://www.ox.security/blog/ruby2shell-ruby-memory-corruption-flaws-expose-applications-to-remote-code-execution-but-is-it-an-actual-risk/) filed it under "More Marketing Than Actual Risk", next to Java4Shell and NGINX2Root.

**IIS2Bleed** (CVE-2026-145705) is the verdict I am least sure of. Microsoft classifies it as an information leak and marks it "Exploitation Less Likely". [Kudelski's advisory](https://kudelskisecurity.com/research/iis2bleed) lists what the researchers' path to code execution needs: HTTP/2 or HTTP/3 reaching HTTP.sys directly, an 8.3 short name for `web.config`, and an explicit `machineKey` inside it. Their exploit is private. Etherscan named this CVE next to NemesIIS in its breach notice without saying which one was used, and the only public data is 74 attempts from 8 IP addresses. It was disclosed the same day as NemesIIS and got similar headlines. One of the two was a single GET.

## What a name tells you

Names used to carry information. In June, [SYRN compared 994 named CVEs with the other 361,589](https://syrn.fr/en/blog/a-named-vulnerability-is-more-exploited-not-more-severe) in its database. Attackers had exploited 26.9% of the named ones in the wild, against 1.65% of the rest, while the average CVSS was almost the same (7.35 against 6.75). A name predicted exploitation and said little about severity.

This year the supply changed. [Intruder's review](https://www.intruder.io/blog/2026-vulnerability-review) counts 107,061 CVEs published between January and November, against about 48,000 in all of 2025. Intruder's explanation is that AI made finding bugs much cheaper, especially memory corruption in old C code. Xint pointed an automated tool at 50,000 lines of nginx and had high-severity findings in 90 minutes. Finding the bug got cheap. Turning it into an exploit that works on someone else's server did not, and the naming happens at the first step.

The scorecard shows the same split. All three justified entries are logic bugs that work with one request, or one short chain, on a default install. All four inflated ones are memory-safety bugs with a hardware or configuration requirement, shown working in a lab. The middle column breaks the rule in both directions. PHP2Shell is memory corruption that attackers did use, and sshole is a logic bug that few people expose. Still, when the next name arrives, bug class and default configuration are the first two things I will check.

The cost of getting this wrong is attention. [Tenable counted](https://www.tenable.com/blog/marketed-vulnerability-disclosure-vs-reality) 16 CVEs added to KEV in the month after PHP2Shell. CVSS alone would have put two of them below 7.0, an Ivanti Connect Secure bug at 4.3 and a Microsoft Outlook bug at 6.5. Attackers were using both, and neither had a logo.

CVE-2026-PEBKAC remains unpatched.
