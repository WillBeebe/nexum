"""Offline checks for built sites and their GitHub plates. Maintained in WillBeebe/catena."""

import argparse
from collections import Counter
from html.entities import html5
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET


# Do not put internal environments, unpublished examples or prototype links on a public site.
PRIVATE = re.compile(
    r"~/repos/|/usr/local/[^/]+/home/|/Users/|/tmp/(?!nx-<uid>/)|\b(?:Elora|Hestia|23 Mothers)\b"
    r"|fairi\.fyi|ecosystem-mocks|DESIGN_SYSTEM\.md|_research/|(?:https?://)?github\.com/WillBeebe/"
    r"(?:comlink-client(?:/|\b)|nexum/blob/main/docs/ECOSYSTEM_ROADMAP\.md)", re.I
)


def private_copy(text):
    # Catena embeds the exact published guide bundle (including model aliases).
    # Those aliases are data, not characters in an example. Site tests separately
    # compare the embedded guide JSON to the checked release bundle.
    editorial = re.sub(r'<script id="guides-data" type="application/json">.*?</script>', '', text, flags=re.S)
    return PRIVATE.search(text) or re.search(r'\bLuna\b', editorial, re.I)


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=False)
        self.ids = Counter()
        self.links = []
        self.invalid_entities = set()
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == 'id':
                self.ids[value] += 1
            elif name in ('src', 'href', 'poster') and value:
                self.links.append(value)

    def handle_entityref(self, name):
        if name + ';' not in html5:
            self.invalid_entities.add(name)


def check_page(root, file):
    text = file.read_text(encoding='utf-8')
    page = Page(text)
    if private_copy(text):
        yield 'private, stale or prototype reference'
    for name in sorted(page.invalid_entities):
        yield f'unknown HTML entity &{name};'
    for name, count in page.ids.items():
        if count > 1:
            yield f'duplicate id: {name}'
    for fragment in re.findall(r'url\([\'"]?#([^\'")]+)', text):
        if fragment not in page.ids:
            yield f'unknown SVG paint or marker id: {fragment}'
    for link in page.links:
        url = urlsplit(link)
        if url.scheme or url.netloc:
            continue
        path = unquote(url.path)
        if not path:
            # The overview applications use client-side hash routers.
            if file.name == 'engineering.html' and url.fragment and unquote(url.fragment) not in page.ids:
                yield f'missing target: {link}'
            continue
        if path == '/_vercel/insights/script.js':
            continue  # Provided by the host.
        target = (root / path.lstrip('/') if path.startswith('/') else file.parent / path).resolve()
        if target.is_dir():
            target = target / 'index.html'
        if not target.is_relative_to(root) or not target.is_file():
            yield f'unpublished local link: {link}'


def check_banner(file):
    text = file.read_text(encoding='utf-8')
    root = ET.fromstring(text)
    if root.tag != '{http://www.w3.org/2000/svg}svg' or root.get('viewBox') != '0 0 840 176':
        yield 'expected an 840 × 176 SVG'
    ids = set()
    for elem in root.iter():
        if elem.get('id'):
            if elem.get('id') in ids:
                yield 'duplicate SVG id'
            ids.add(elem.get('id'))
        if elem.tag.split('}')[-1] in ('script', 'foreignObject'):
            yield 'active SVG content'
        for attr, value in elem.attrib.items():
            if attr.startswith('on') or (attr.endswith('href') and not value.startswith('#')):
                yield 'active or external SVG attribute'
    if private_copy(text) or re.search(r'@import|url\(\s*[\'\"]?(?!#)[a-z]', text, re.I):
        yield 'private or external SVG reference'


def audit(root, repo):
    for name in ('index.html', 'engineering.html', 'tokens.css', 'shell.css', 'blueprint.css', 'ecosystem.js'):
        if not (root / name).is_file():
            yield f'missing published asset: {name}'
    for page in sorted(root.rglob('*.html')):
        for issue in check_page(root, page):
            yield f'{page.relative_to(root)}: {issue}'
    readme = (repo / 'README.md').read_text(encoding='utf-8')
    if private_copy(readme):
        yield 'README: private, stale or prototype reference'
    for mode in ('light', 'dark'):
        paths = set(re.findall(r'(?:srcset|src)="(?:\./)?(assets/[^" ]+-' + mode + r'\.svg)"', readme))
        if not paths:
            yield f'README: missing {mode} plate'
        for name in paths:
            for issue in check_banner(repo / name):
                yield f'{name}: {issue}'
    if (repo / 'collection.json').is_file():
        count = len(json.loads((repo / 'collection.json').read_text())['components'])
        for file in [repo / 'README.md', *root.rglob('*.html'), *(repo / 'assets').glob('*.svg')]:
            for n in re.findall(r'\b(\d+) (?:cataloged(?: components|:)|Catena components|collection components)', file.read_text(), re.I):
                if int(n) != count:
                    yield f'{file.name}: catalog has {count} components, not {n}'


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('output', type=Path, help='built site root')
    cli.add_argument('--repo', type=Path, default=Path.cwd(), help='checkout with the public README and assets')
    args = cli.parse_args()
    errors = list(audit(args.output.resolve(), args.repo.resolve()))
    if errors:
        raise SystemExit('\n'.join(errors))
    print('Checked public pages, links and README plates.')
