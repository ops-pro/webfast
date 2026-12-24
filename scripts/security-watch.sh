#!/usr/bin/env bash
# What is new in the places the project watches for security news (docs/security.md, "What is
# watched"): the advisories and releases of the servers it is compared with — nginx, Angie,
# Caddy, lighttpd, Apache httpd — the advisories of the libraries it is built on and of the CRS
# its request filter bundles, and the research that names most new attacks on HTTP.
#
#   scripts/security-watch.sh           what is there now and not in the ledger; exit 1 if any
#   scripts/security-watch.sh --seen    records what is there now as read
#
# A source is a page or a feed and what is taken from it: CVE or GHSA ids, or the titles of a
# feed (releases, tags, articles). The ledger, scripts/security-watch.seen, has a source and an
# item per line: what has been read and weighed. An item that is not in it is printed with the
# page to read. After reading it, and writing down in docs/security.md what it means here,
# `--seen` records it. A source that cannot be read is a warning, not a finding (exit 2 when
# none could be read).
#
# The advisories for the crates Cargo.lock names are not here: they are cargo-deny's (RustSec),
# run by CI on every push and once a week (.github/workflows/watch.yml). The pages below show
# what is found in those projects whether or not the version in use had it.
# Needs curl; GitHub's pages are read as anyone's browser would, without its API or a token.
set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
ledger=$root/scripts/security-watch.seen
record=no
case ${1:-} in
  "") ;;
  --seen) record=yes ;;
  *)
    sed -n '2,21s/^# \{0,1\}//p' "$0"
    exit 64
    ;;
esac

# name | what is taken (cve, ghsa, atom, rss) | the page or feed | where to read about a new item
sources() {
  cat <<'EOF'
nginx|cve|https://nginx.org/en/security_advisories.html|https://nginx.org/en/security_advisories.html
nginx|atom|https://github.com/nginx/nginx/releases.atom|https://nginx.org/en/CHANGES
angie|cve|https://en.angie.software/angie/docs/oss_changes/|https://en.angie.software/angie/docs/oss_changes/
angie|atom|https://github.com/webserver-llc/angie/tags.atom|https://en.angie.software/angie/docs/oss_changes/
caddy|ghsa|https://github.com/caddyserver/caddy/security/advisories|https://github.com/caddyserver/caddy/security/advisories
caddy|atom|https://github.com/caddyserver/caddy/releases.atom|https://github.com/caddyserver/caddy/releases
lighttpd|atom|https://github.com/lighttpd/lighttpd1.4/tags.atom|https://www.lighttpd.net/
httpd|cve|https://httpd.apache.org/security/vulnerabilities_24.html|https://httpd.apache.org/security/vulnerabilities_24.html
httpd|atom|https://github.com/apache/httpd/tags.atom|https://downloads.apache.org/httpd/CHANGES_2.4
rustls|ghsa|https://github.com/rustls/rustls/security/advisories|https://github.com/rustls/rustls/security/advisories
rustls-webpki|ghsa|https://github.com/rustls/webpki/security/advisories|https://github.com/rustls/webpki/security/advisories
aws-lc-rs|ghsa|https://github.com/aws/aws-lc-rs/security/advisories|https://github.com/aws/aws-lc-rs/security/advisories
aws-lc|ghsa|https://github.com/aws/aws-lc/security/advisories|https://github.com/aws/aws-lc/security/advisories
hyper|ghsa|https://github.com/hyperium/hyper/security/advisories|https://github.com/hyperium/hyper/security/advisories
h2|ghsa|https://github.com/hyperium/h2/security/advisories|https://github.com/hyperium/h2/security/advisories
h3|ghsa|https://github.com/hyperium/h3/security/advisories|https://github.com/hyperium/h3/security/advisories
quinn|ghsa|https://github.com/quinn-rs/quinn/security/advisories|https://github.com/quinn-rs/quinn/security/advisories
tokio|ghsa|https://github.com/tokio-rs/tokio/security/advisories|https://github.com/tokio-rs/tokio/security/advisories
zstd|ghsa|https://github.com/facebook/zstd/security/advisories|https://github.com/facebook/zstd/security/advisories
mimalloc|ghsa|https://github.com/microsoft/mimalloc/security/advisories|https://github.com/microsoft/mimalloc/security/advisories
libinjection|ghsa|https://github.com/libinjection/libinjection/security/advisories|https://github.com/libinjection/libinjection/security/advisories
crs|ghsa|https://github.com/coreruleset/coreruleset/security/advisories|https://github.com/coreruleset/coreruleset/security/advisories
crs|atom|https://github.com/coreruleset/coreruleset/releases.atom|https://github.com/coreruleset/coreruleset/blob/main/CHANGES.md
research|rss|https://portswigger.net/research/rss|https://portswigger.net/research
EOF
}

# titles <tag>: the first title after each <tag> of the feed on standard input (the feed's own
# title comes before any of them).
titles() {
  awk -v tag="<$1" '
    index($0, tag) { inside = 1 }
    inside && /<title/ {
      sub(/.*<title[^>]*>/, ""); sub(/<\/title>.*/, "")
      sub(/^[ \t\r]*<!\[CDATA\[/, ""); sub(/\]\]>[ \t\r]*$/, "")
      # One line of text with single spaces: a tab is what parts the fields of the ledger.
      gsub(/[ \t\r]+/, " "); sub(/^ /, ""); sub(/ $/, "")
      if ($0 != "") print
      inside = 0
    }'
}

# items <what>: the items of that kind in the page on standard input, one per line.
items() {
  case $1 in
    cve) grep -oE 'CVE-[0-9]{4}-[0-9]{4,}' || true ;;
    ghsa) grep -oE 'GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}' || true ;;
    atom) titles entry ;;
    rss) titles item ;;
    *)
      echo "security-watch: $1 is no kind of source" >&2
      return 2
      ;;
  esac | sort -u
}

warn() {
  if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::warning::$*"; else echo "warning: $*" >&2; fi
}

[ -f "$ledger" ] || : > "$ledger"
fresh=$(mktemp)
trap 'rm -f "$fresh"' EXIT
total=0 unread=0 news=0
while IFS='|' read -r name what url read; do
  [ -n "$name" ] || continue
  total=$((total + 1))
  if ! page=$(curl -fsSL --retry 2 --max-time 60 -A security-watch "$url"); then
    warn "$name: $url could not be read"
    unread=$((unread + 1))
    continue
  fi
  found=$(items "$what" <<< "$page")
  if [ -z "$found" ]; then
    # A project that has published no advisory has an empty list, and that is news to nobody;
    # anything else empty is a page that is no longer what it was.
    case $what:$page in
      ghsa:*security/advisories*) ;;
      *)
        warn "$name: nothing found at $url (has the page changed?)"
        unread=$((unread + 1))
        ;;
    esac
    continue
  fi
  known=$(awk -F'\t' -v key="$name/$what" '$1 == key { print $2 }' "$ledger" | sort -u)
  new=$(comm -23 <(printf '%s\n' "$found") <(printf '%s\n' "$known"))
  [ -n "$new" ] || continue
  news=$((news + $(printf '%s\n' "$new" | wc -l)))
  echo "$name: read $read"
  printf '%s\n' "$new" | sed 's/^/  /'
  # A page shows its newest items only: with none of the old ones left on it, there were
  # more new ones than it holds.
  if [ -n "$known" ] && [ -z "$(comm -12 <(printf '%s\n' "$found") <(printf '%s\n' "$known"))" ]; then
    echo "  (nothing read before is still on the page: there may be more than it shows)"
  fi
  printf '%s\n' "$new" | awk -v key="$name/$what" '{ print key "\t" $0 }' >> "$fresh"
done < <(sources)

if [ "$record" = yes ]; then
  sort -u -o "$ledger" "$ledger" "$fresh"
  echo "recorded as read: $news (in $(basename "$ledger"))"
  exit 0
fi
if [ "$news" -gt 0 ]; then
  echo "$news not read yet: weigh them (docs/security.md), then scripts/security-watch.sh --seen"
  exit 1
fi
if [ "$unread" -eq "$total" ]; then
  echo "no source could be read" >&2
  exit 2
fi
echo "nothing new in $((total - unread)) of $total sources"
