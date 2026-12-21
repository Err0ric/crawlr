"""core/creator_links.py: the account a link names. The cases are shared with tests/js/adult.test.mjs."""

import json
from pathlib import Path

from core import creator_links as cl

FIX = json.loads((Path(__file__).parent / "fixtures" / "adult" / "creator_links.json").read_text(encoding="utf-8"))


def test_an_address_names_one_account_or_none():
    for address, want in FIX["cases"]:
        assert cl.creator(address) == want, address
    for bad in (None, 7, [], {}, "x" * 500):
        assert cl.creator(bad) is None


def test_accounts_written_in_text():
    for text, want in FIX["text"]:
        assert [f'{c["site"]}/{c["slug"]}' for c in cl.in_text(text)] == want, text
    assert cl.in_text(None) == [] and cl.in_text(7) == []


def test_one_entry_per_account_and_a_bound():
    many = [f"https://onlyfans.com/sam{i:03d}" for i in range(60)]
    assert len(cl.creators(many)) == cl.MAX_PER_PAGE
    assert cl.creators(["https://onlyfans.com/samexample", "https://www.onlyfans.com/SAMEXAMPLE/", "https://fansly.com/samexample"]) == [
        {"site": "OnlyFans", "slug": "samexample", "url": "https://onlyfans.com/samexample"},
        {"site": "Fansly", "slug": "samexample", "url": "https://fansly.com/samexample"}]


def test_every_creator_host_is_on_the_adult_list():
    from core import adult_sites
    for host in cl.HOSTS:
        assert adult_sites.is_adult_site(url=f"https://{host}/x"), host
