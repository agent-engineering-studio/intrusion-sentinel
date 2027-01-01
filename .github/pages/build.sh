#!/usr/bin/env bash
# Builds the website (GitHub Pages) from README.md and the guides in docs/: one HTML page each, into _site/.
# Run from anywhere: .github/pages/build.sh. Uses pandoc if it is installed, else the pandoc container (Docker), so the
# page built on a laptop is the page built by the workflow.
set -euo pipefail

cd "$(dirname "$0")/../.."

# The guides name the repository they were written in and its website. A copy of the repository (a fork) builds a site
# of its own: there the pages name the copy and its site, so that "clone", "download" and every link lead to the
# repository the reader is looking at. The files stay the same in both: only the built pages differ.
#   GITHUB_REPOSITORY  owner/name of the repository that builds (set by GitHub Actions)
#   SITE_URL           the address of the site being built (the workflow passes it); empty: the address is left as written
ORIGIN=agent-engineering-studio/intrusion-sentinel
ORIGIN_SITE=agentengineering.it/intrusion-sentinel
REPO=${GITHUB_REPOSITORY:-$ORIGIN}
[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { echo "build.sh: GITHUB_REPOSITORY is not owner/name: $REPO" >&2; exit 2; }
SITE=${SITE_URL:-}
SITE=${SITE#http://}; SITE=${SITE#https://}; SITE=${SITE%/}
[[ -z "$SITE" || "$SITE" =~ ^[A-Za-z0-9._/-]+$ ]] || { echo "build.sh: SITE_URL is not an address: $SITE_URL" >&2; exit 2; }
REPO_URL=https://github.com/$REPO
PANDOC_IMAGE=pandoc/core:3.5
OUT=_site
TEMPLATE=.github/pages/template.html

run_pandoc() {
  if command -v pandoc >/dev/null 2>&1; then pandoc "$@"; else docker run --rm -v "$PWD:/data" -w /data "$PANDOC_IMAGE" "$@"; fi
}

# A link to a file that is not a page of the site (code, examples, the licence) goes to the repository; a link to a
# guide or to the README goes to its page. $1: the Markdown file, $2: where the site's root is from it ("" or "../").
links() {
  sed -E \
    -e "s#\]\((\.\./)*(lab|deploy|src|tests|infra)/#](${REPO_URL}/blob/main/\2/#g" \
    -e "s#\]\((\.\./)*(LICENSE|NOTICE|SECURITY\.md|RESPONSIBLE_USE\.md|CONTRIBUTING\.md|CODE_OF_CONDUCT\.md|CHANGELOG\.md)([)\#])#](${REPO_URL}/blob/main/\2\3#g" \
    -e "s#\]\((\.\./)*(docs/)?reference\.md#](${REPO_URL}/blob/main/docs/reference.md#g" \
    -e "s#\]\(((\.\./)*([a-z0-9-]+/)*)README\.md#](\1index.html#g" \
    -e "s#\]\(((\.\./)*([a-z0-9-]+/)*[a-z0-9-]+)\.md#](\1.html#g" \
    "$1" | names
}

# In a copy of the repository: its own name and its own site instead of the original's. In the original: nothing changes.
names() {
  if [[ "$REPO" == "$ORIGIN" ]]; then cat; return; fi
  if [[ -n "$SITE" ]]; then
    sed -E -e "s#https?://${ORIGIN_SITE//./\\.}/?#https://${SITE}/#g" -e "s#${ORIGIN//./\\.}#${REPO}#g"
  else
    sed -E -e "s#${ORIGIN//./\\.}#${REPO}#g"
  fi
}

# An address that a guide had before it moved keeps working: a page that sends the browser to the new one.
# $1: the old page, $2: the new one, from the old one's folder.
moved() {
  printf '<!doctype html>\n<meta charset="utf-8">\n<title>Moved</title>\n<meta http-equiv="refresh" content="0; url=%s">\n<link rel="canonical" href="%s">\n<p>This page moved: <a href="%s">%s</a>.</p>\n' \
    "$2" "$2" "$2" "$2" > "$OUT/$1"
}

# A copy says, at the foot of every page, which repository it is a copy of.
FORK=()
[[ "$REPO" == "$ORIGIN" ]] || FORK=(--variable origin="$ORIGIN" --variable originurl="https://github.com/$ORIGIN")

# $1: source, $2: page, $3: the site's root from the page, $4: the page's language, $5: its title in the browser tab.
page() {
  mkdir -p "$(dirname "$OUT/$2")"
  links "$1" > "$OUT/.page.md"
  run_pandoc "$OUT/.page.md" --from gfm --to html5 --standalone --template "$TEMPLATE" \
    --toc --toc-depth=2 --metadata pagetitle="$5" --variable root="$3" --variable lang="$4" \
    --variable repo="$REPO_URL" ${FORK[@]+"${FORK[@]}"} --output "$OUT/$2"
  rm -f "$OUT/.page.md"
}

rm -rf "$OUT"
mkdir -p "$OUT/docs"
cp -R docs/images "$OUT/docs/images"
touch "$OUT/.nojekyll"

page README.md                index.html                  ""    en "Intrusion Sentinel"
page docs/install.md          docs/install.html           "../" en "Install · Intrusion Sentinel"
page docs/connect-claude.md   docs/connect-claude.html    "../" en "Connect Claude · Intrusion Sentinel"
page docs/lab.md              docs/lab.html               "../" en "The test lab · Intrusion Sentinel"
page docs/vpn.md              docs/vpn.html               "../" en "The VPN · Intrusion Sentinel"
page docs/ai-agents.md        docs/ai-agents.html         "../" en "AI agents on this project · Intrusion Sentinel"

# One folder for each cloud.
page docs/azure/README.md        docs/azure/index.html        "../../" en "Azure · Intrusion Sentinel"
page docs/azure/resources.md     docs/azure/resources.html    "../../" en "The Azure resources, drawn · Intrusion Sentinel"
page docs/azure/connect.md       docs/azure/connect.html      "../../" en "Connect Azure · Intrusion Sentinel"
page docs/azure/machine.md       docs/azure/machine.html      "../../" en "A machine on Azure · Intrusion Sentinel"
page docs/azure/architecture.md  docs/azure/architecture.html "../../" en "Protecting the machine on Azure · Intrusion Sentinel"
page docs/azure/platform.md      docs/azure/platform.html     "../../" en "Connect a platform · Intrusion Sentinel"
page docs/azure/ai-attacks.md    docs/azure/ai-attacks.html   "../../" en "Attacks on a cloud AI platform · Intrusion Sentinel"
page docs/google-cloud/README.md docs/google-cloud/index.html "../../" en "Google Cloud · Intrusion Sentinel"
page docs/aws/README.md          docs/aws/index.html          "../../" en "AWS · Intrusion Sentinel"

moved docs/azure.html            azure/connect.html
moved docs/azure-vm.html         azure/machine.html
moved docs/cloud-ai-attacks.html azure/ai-attacks.html

echo "Built $OUT/: $(find "$OUT" -name '*.html' | wc -l | tr -d ' ') pages"
