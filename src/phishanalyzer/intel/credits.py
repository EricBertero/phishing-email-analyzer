"""
Code Created by: Eric Bertero

2026-12-27
* credits.py
* Who made the lists the app uses, and the license texts that have to be shown with them
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Credit:
    """One source, as shown on the "Lists we use" page."""

    name: str
    what_for: str
    credit: str
    url: str
    license_name: str
    license_url: str = ""
    # the full text, for licenses that say it has to come with the copy
    license_text: str = ""
    # the `name` of each list this covers, so a test can find a list without credit
    lists: tuple[str, ...] = ()


# copied word for word from github.com/Phishing-Database/Phishing.Database, do not edit
PHISHING_DATABASE_LICENSE = """\
MIT License

Copyright (c) 2018-2026 Mitchell Krog - github.com/mitchellkrogza
Copyright (c) 2018-2026 Nissar Chababy - github.com/funilrys
Copyright (c) 2018-2026 Phishing.Database Contributors - github.com/Phishing-Database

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
"""

# copied word for word from github.com/eset/malware-ioc, do not edit
ESET_LICENSE = """\
Copyright (c) 2014-2018 ESET spol. s r.o.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
"""

CC_BY = "https://creativecommons.org/licenses/by/4.0/"

CREDITS = [
    Credit(
        name="CERT Polska Warning List",
        what_for="Links to known phishing sites",
        credit="Warning List, CERT Polska",
        url="https://cert.pl/en/warning-list/",
        license_name="Terms of the list",
        license_url="https://cert.pl/en/warning-list/",
        lists=("cert_pl",),
    ),
    Credit(
        name="Phishing.Database",
        what_for="Links to sites reported as phishing",
        credit="Mitchell Krog, Nissar Chababy and Phishing.Database Contributors",
        url="https://github.com/Phishing-Database/Phishing.Database",
        license_name="MIT",
        license_text=PHISHING_DATABASE_LICENSE,
        lists=("phishing_db", "phishing_db_pages"),
    ),
    Credit(
        name="Newly registered domains",
        what_for="Sites and senders whose domain is only days old",
        credit="smet.cz. Only the domain names are kept, sorted.",
        # their terms ask for a link to the front page
        url="https://smet.cz/",
        license_name="CC BY 4.0",
        license_url=CC_BY,
        lists=("new_domains",),
    ),
    Credit(
        name="Chrome UX Report",
        what_for="Popular sites, so they aren't flagged by mistake",
        credit="Google, collected by zakird/crux-top-lists",
        url="https://developer.chrome.com/docs/crux/methodology",
        license_name="CC BY 4.0",
        license_url=CC_BY,
        lists=("popular_sites",),
    ),
    Credit(
        name="Spamhaus DROP",
        what_for="Networks run by criminals",
        credit="The Spamhaus Project",
        url="https://www.spamhaus.org/drop/",
        license_name="Spamhaus DROP terms",
        license_url="https://www.spamhaus.org/drop/terms/",
        lists=("spamhaus_drop", "spamhaus_drop_v6"),
    ),
    Credit(
        name="ESET malware indicators",
        what_for="Attachments that are known malware",
        credit="ESET spol. s r.o., collected by MicroHealth, LLC",
        url="https://github.com/eset/malware-ioc",
        license_name="BSD-2-Clause",
        license_text=ESET_LICENSE,
        lists=("malware_hashes",),
    ),
    Credit(
        name="Cisco Talos indicators",
        what_for="Attachments that are known malware",
        credit="Cisco Talos, collected by MicroHealth, LLC",
        url="https://github.com/Cisco-Talos/IOCs",
        license_name="CC0 1.0",
        license_url="https://creativecommons.org/publicdomain/zero/1.0/",
        lists=("malware_hashes",),
    ),
    Credit(
        name="IANA list of registries",
        what_for="Where to ask how old a domain is, when that check is on",
        credit="IANA",
        url="https://data.iana.org/rdap/",
        license_name="IANA licensing terms",
        license_url="https://www.iana.org/help/licensing-terms",
        lists=("rdap_servers",),
    ),
    # this one comes inside the tldextract library, so it isn't in `lists`
    Credit(
        name="Public Suffix List",
        what_for="Telling a company's domain apart from an ending such as co.uk",
        credit="Mozilla Foundation and contributors, included with tldextract",
        url="https://publicsuffix.org/",
        license_name="MPL 2.0",
        license_url="https://mozilla.org/MPL/2.0/",
    ),
]
