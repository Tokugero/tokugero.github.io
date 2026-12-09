---
name: publish-article
description: Convert an Obsidian article draft (stage edit or later) into a Jekyll post under articles/projects/. For non-CTF articles; CTF writeups use ctf-writeup.
disable-model-invocation: true
argument-hint: <absolute path to draft in ~/personal/articles/>
allowed-tools: Read, Write, Bash, Grep, Glob
---

# publish-article

Turn one vault draft into a post in this repo. Write the file; the operator commits.

## 1. Gate the draft

Read the draft at `$ARGUMENTS` (absolute path under `~/personal/articles/`). Its frontmatter `stage:` must be `edit` or `published`; otherwise stop and report the stage. Require `title`, `date`, and a prose body (`## Draft`, or the body if sections were collapsed). Draft path `articles/projects/<project>/...` is the only supported shape; anything else, stop and ask, because no nav exists for it.

## 2. Place it

Write `articles/projects/<project>/<date>-<kebab-title>.md` (kebab-case, alphanumerics and hyphens). Create the project directory if missing; add no nav pages. `articles/projects.md` is the only nav parent, matching the existing post.

## 3. Front matter

Copy the key order of the existing post in `articles/projects/`:

```yaml
---
layout: post
title: "<title>"
date: <date> 00:00:00 -0700
categories: projects
description: <summary>
parent: Projects
tags:
- <tag>
---
```

Omit `description` when `summary` is empty. Omit `grand_parent`, `event`, `published` and `publish_after`; those belong to CTF posts and embargoes.

## 4. Body

Keep the author's prose verbatim; change syntax only.
- Drop template headings (`Key Takeaway`, `Notes`, `Outline`, `Draft`) and everything under `Notes` and `Outline`; the body is the draft.
- Wikilinks into the vault become their display text (`[[a|b]]` becomes `b`, `[[a]]` becomes `a`).
- Callouts `> [!type] Title` become `> **Title:**` followed by the callout body.
- Embeds `![[img.png]]`: copy the image into `assets/images/articles/<project>/` and link `/assets/images/articles/<project>/img.png`. Embeds of notes become plain text or are dropped.
- Remove HTML comments.
- Remove URLs, issue numbers and PR references that point at external repos; keep the bare project name if the sentence needs it.

## 5. Check and report

Run `bundle exec jekyll build`; it must pass. Then report:
- the post path and any copied images
- warnings: empty tags, empty summary, dropped wikilinks or embeds
- the published URL, `https://tokugero.github.io/articles/projects/<project>/<filename>.html` (pages outside `_posts` keep their path and `.html`; `_config.yml` defines no permalink for them)
- the operator's follow-up in the vault draft: set `stage: published` and `publish-url:` to that URL

Edit nothing in `~/personal` and leave committing and pushing to the operator.
