---
title: What a screenshot can prove
description: How to separate observations from conclusions in a test report.
date: 2026-12-25
category: guia
draft: false
---

A screenshot shows a confirmation message. Is that enough to say a change was saved? It depends on the question. The image records what someone saw at a particular moment. Finding out what happened next takes a second observation.

## Two claims, two kinds of evidence

Imagine a fictional app where someone changes their profile language. They select “Save” and see “Preferences updated.”

- **The interface confirmed the change.** The screenshot supports this claim.
- **The preference persisted.** To check this, reopen the profile in a new session and observe the selected language.

Even if that check succeeds, the result applies only to this test. Other accounts and devices remain untested.

## Reporting the result

> The screen displayed “Preferences updated.” After signing in again with the same account, the profile appeared in Spanish again. No other devices were tested.

This fictional example separates the message, the follow-up observation and the limits of the study. A reader can tell what still needs checking.

## Before publishing

For work involving a former organization, review what you may share. Replace real data with synthetic examples and consider whether dates, images and descriptions together could identify the organization. Keep the report private if you lack permission to disclose the case.
