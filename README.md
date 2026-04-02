# BucketBounty

Tiny CLI for spotting **S3 bucket subdomain takeovers** by looking for the `NoSuchBucket` error in HTTP responses.

If the page you hit coughs up:

```
<Code>NoSuchBucket</Code>
```

…I’m treating that as “yeah, someone can probably claim this bucket name and ruin your day”.

## The Problem
Checking CNAMEs manually sucks.

Half the time I’m staring at a long list from `subfinder`/`amass`, opening tabs, grepping DNS, guessing if it’s S3, then poking it again because redirects and weird hosting setups exist.

I wanted a fast Python script I can just pipe recon output into and get a quick list of stuff that screams `NoSuchBucket`.

## Installation
Clone it and pip install the requirements, you know the drill.

## Usage
From a file:

```bash
python bucketbounty.py --list subs.txt
```

Piping data:

```bash
cat subs.txt | python bucketbounty.py
```

Output:
- Prints **SAFE** in green
- Prints **VULNERABLE** in bright red
- Writes vulnerable targets to `results.txt`

## Local testing (dummy server)
In one terminal:

```bash
python dummy_server.py
```

In another:

```bash
python bucketbounty.py --list dummy_targets.txt
```

The dummy server includes `/vulnerable` which returns an AWS-style `NoSuchBucket` XML body.

## Disclaimer
Only run this against targets you’re allowed to test (bug bounty scope / written permission). If you don’t have permission, don’t be that person.
