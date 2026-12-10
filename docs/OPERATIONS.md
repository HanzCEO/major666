# Operations runbook

This document covers the day to day of running the honeypot and the moment it
actually pays off, which is the handoff.

## Daily checks

Three things are worth a look each morning.

First, is it alive.

```sh
docker compose ps
docker compose exec honeypot /usr/local/bin/honeypot health
```

Second, is anyone hitting it.

```sh
docker compose exec honeypot /usr/local/bin/honeypot report \
  -file /var/lib/honeypot/evidence.jsonl
```

Third, has anything been stolen and then used. The `credential attribution`
section of that report is the only part that answers this. A credential that was
exposed but never used is noise. A credential that was exposed and then used from
the same address is a campaign.

## Reading the evidence log

The log is JSONL. One line per request. The fields that matter most are these.

| field | why it matters |
| --- | --- |
| `ts` | when the request happened |
| `remote_ip` | the resolved client address, after trusted proxy handling |
| `session_id` | groups one client across requests |
| `path` | what they asked for |
| `matched_rule` | what the honeypot decided the request was |
| `status` | what they got |
| `exposed_credential_ids` | which secret this response leaked |
| `presented_credential_ids` | which secret this request carried |
| `dwell_ms` | how long they waited, which separates a scanner from a person |

A scanner produces thousands of lines with a low dwell time and no session reuse.
A person produces fewer lines, reuses one session and reads the leaked files.
Then they come back with the key. Filter on `presented_credential_ids` being non empty
and you get the second group.

To pull just the moments a stolen key came back.

```sh
jq -c 'select(.presented_credential_ids != null)' \
  /var/lib/honeypot/evidence.jsonl
```

To follow one address.

```sh
jq -c 'select(.remote_ip == "203.0.113.9")' \
  /var/lib/honeypot/evidence.jsonl
```

## Rotating the brand

The company identity is configuration, not code. To retarget the whole deception
without a rebuild, change the environment and restart.

```sh
HONEYPOT_BRAND_NAME="Voltaic Labs" \
HONEYPOT_BRAND_DOMAIN="voltaiclabs.io" \
HONEYPOT_AD_COPY="Voltaic Labs sells the GPUs you are borrowing." \
docker compose up -d
```

Rotating the credentials is a separate decision. Set
`HONEYPOT_EPHEMERAL_SECRETS=true` to generate a fresh set on every boot. Do this
only when you want to burn the current bait, because every key an attacker has
already stolen stops working at that moment. That removes the reason for them to
keep coming back, which is the opposite of what the honeypot wants.

The normal path is to leave the seed file alone. It is written to
`/var/lib/honeypot/instance.json` on first boot and reused afterwards. A restart
therefore does not disturb a campaign in progress.

Back that file up. Losing it loses every credential you have handed out.

## The state volume

The image creates `/var/lib/honeypot` owned by the nonroot user, which is what
lets a fresh named volume inherit that ownership. If you switch to a host bind
mount instead, the ownership comes from the host, and the container may not be
able to write there.

The honeypot survives that. It prints a warning and keeps writing evidence to
standard output. A permissions mistake therefore costs you the file and not the
service. You will see this on startup.

```
honeypot: evidence file unavailable, continuing with standard output only: open
/var/lib/honeypot/evidence.jsonl: permission denied
```

Fix it by giving the directory to the container user, or by pointing the two paths
at somewhere writable.

```sh
sudo chown -R 65532:65532 /srv/honeypot-state
```

The same applies to the seed file. Losing the seed rotates every credential on the
next boot, which burns the current bait.

## Handoff package

When you decide to report, build a package rather than a screenshot. A useful
package has five parts.

1. The summary in text and in JSON.

```sh
honeypot report -file /var/lib/honeypot/evidence.jsonl > summary.txt
honeypot report -file /var/lib/honeypot/evidence.jsonl -json > summary.json
```

2. The raw evidence for the window in question, trimmed to the addresses you are
   reporting. Do not send the whole log if only one campaign matters.

```sh
jq -c 'select(.remote_ip == "203.0.113.9")' \
  /var/lib/honeypot/evidence.jsonl > campaign.jsonl
```

3. The credential attribution chain. This is the part that turns a pile of
   requests into a story. It names the leak path, the address, the first use, and
   the delay between theft and use.

4. A short written timeline in plain language. State what was served. State that
   it was fabricated. State that no real system was accessed. This matters,
   because the log otherwise looks like a real breach.

5. A statement of what the honeypot is. Say plainly that it is a deception system
   operated by you. Say that it serves invented data. Say that it makes no
   outbound connections and performs no counterattack.

Include the instance id from `summary.json` so a later package can be tied to the
same deployment.

## What not to do

Do not contact the attacker. Do not reply to them. Do not attempt to access
anything they control.

Do not let the honeypot reach the internet outbound. The image has no such
requirement. A network policy that blocks egress is a cheap guarantee that
nothing unexpected happens.

Do not run this on a host that holds real data. It is meant to be a separate
machine with nothing else on it. If it shares a network with production, a
compromise of the container becomes a foothold rather than a dead end.

## Capacity

The image is small and idle cheap. One instance handles a large amount of scanner
traffic, because most of it is answered from memory in microseconds. The expensive
paths are the tarpit and the drift sampler. Both are bounded by the request
itself.

If the evidence volume fills, the recorder drops records rather than failing
requests. That is deliberate. Losing evidence is bad. Losing the honeypot because
a disk filled is worse. Watch the volume and rotate the log.

```sh
du -sh /var/lib/docker/volumes/major666_honeypot-state/_data
```

Rotate by moving the file aside and sending the process a restart signal. The
recorder appends, which means a moved file is simply replaced on the next write.
