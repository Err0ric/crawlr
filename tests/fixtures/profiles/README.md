# Profile source fixtures

Recorded once by hand on 2026-11-26 from each API (see the module docstrings under
`modules/profiles/` for the request), then cut down. Every person in them is invented: the
names, handles, emails, text, IDs and picture addresses were replaced, and the shape and the
field names are the API's own. The tests never use the network.

Launchpad and Gitea.com were recorded on 2026-11-27 in the same way. The Mastodon instances
other than mastodon.social answer in the tests with `mastodon_found.json`, its host replaced.

The link-in-bio pages were recorded on 2026-12-20. `linktree_found.html` keeps the shape of the
page's `__NEXT_DATA__` with an invented person; `linktree_not_found.html`, `carrd_found.html` and
`carrd_not_found.html` are cut down from the recorded pages. `linkinbio_challenge.html` is the
challenge page lnk.bio sent, shortened. `linkinbio_page_handwritten.html` is written by hand: it
has the canonical link and og:url that Beacons and bio.link pages were seen to carry, and
plain anchors, and is not a copy of either layout.
