# TungTrip

TungTrip makes noise when someone touches a fake payment. It is Go middleware that plants decoy transfer IDs, endpoints and API keys in a payment API and alerts the first time anyone touches one. It never blocks a request or changes a response.

This is a prototype, tested only on a fake API with synthetic traffic. It is not ready for a real payment system.

## Why

Some payment APIs number transfers in sequence, so an attacker can guess them. Random IDs cannot be guessed, but they can leak from logs, exports and backups. Rate limits look for speed and miss attackers who go slowly or keep changing address. A decoy ID belongs to nobody, so any request for one is suspicious, however slow it is.

## Results

### Guessed IDs

Attacks caught within 300 requests, 1% decoys, 3000 runs (median request that raised the first alert)

| Attacker | Decoy IDs | Rate limit | Not-found limit |
| --- | --- | --- | --- |
| Fast: 300 a minute, one address | 96% (70) | 100% (61) | 100% (21) |
| Slow: 1 a minute, one address | 96% (70) | 0% | 100% (21) |
| Rotating: new address and account every 5 | 96% (70) | 0% | 0% |
| Careful: only IDs it already owns | 0% | 0% | 0% |
| False alarms per 10,000 normal requests | 0.56 | 3.00 | 0.00 |

How many decoys are enough? Rotating attacker, 300 guesses

| Share of IDs that are decoys | Caught | Predicted | False alarms per 10,000 |
| --- | --- | --- | --- |
| 0.10% | 25.6% | 25.9% | 0.06 |
| 0.25% | 53.1% | 52.8% | 0.20 |
| 0.50% | 78.5% | 77.8% | 0.34 |
| 1.00% | 95.7% | 95.1% | 0.56 |
| 2.00% | 99.8% | 99.8% | 1.09 |
| 5.00% | 100.0% | 100.0% | 2.34 |

### Stolen UUIDs

The attacker has a leaked list of 10,000 UUIDs with the decoys planted in it, and uses 300 of them unless the row says otherwise. The flawed API returns other customers' records. The secure API answers "not found".

Stolen UUIDs, 1% of the leaked list are decoys, 3000 runs

| Attacker | Decoy IDs | Rate limit | Not-found limit |
| --- | --- | --- | --- |
| Flawed API, fast | 96% (62) | 100% (61) | 0% |
| Flawed API, slow | 96% (62) | 0% | 0% |
| Flawed API, rotating | 96% (62) | 0% | 0% |
| Flawed API, slow, tries only 10 IDs | 10% (5) | 0% | 0% |
| Secure API, fast | 96% (62) | 100% (61) | 100% (21) |
| Secure API, slow | 96% (62) | 0% | 100% (21) |
| Secure API, rotating | 96% (62) | 0% | 0% |
| False alarms per 10,000 normal requests | 0.00 | 3.00 | 0.00 |

### Which merchants leaked?

Each merchant has its own decoys, so an alert names the merchant whose list leaked. The attacker mixes the 20 stolen lists and uses some of the 2,000 IDs.

20 of 150 merchants leak a list of 100 UUIDs each, flawed API, 1000 runs

| Decoys per merchant | Stolen IDs used | Theft noticed | Leaking merchants named (of 20) | Innocent merchants named |
| --- | --- | --- | --- | --- |
| 1 | 100 | 65% | 1.0 | 0 |
| 1 | 300 | 96% | 3.0 | 0 |
| 1 | 1000 | 100% | 10.1 | 0 |
| 1 | 2000 | 100% | 20.0 | 0 |
| 2 | 100 | 90% | 2.0 | 0 |
| 2 | 300 | 100% | 5.5 | 0 |
| 2 | 1000 | 100% | 15.0 | 0 |
| 2 | 2000 | 100% | 20.0 | 0 |
| 5 | 100 | 100% | 4.5 | 0 |
| 5 | 300 | 100% | 11.2 | 0 |
| 5 | 1000 | 100% | 19.4 | 0 |
| 5 | 2000 | 100% | 20.0 | 0 |
| 10 | 100 | 100% | 8.0 | 0 |
| 10 | 300 | 100% | 16.0 | 0 |
| 10 | 1000 | 100% | 20.0 | 0 |
| 10 | 2000 | 100% | 20.0 | 0 |

Noticing a leak needs far fewer decoys than finding every source. One decoy per 100 rows noticed 96% of thefts that used 300 IDs, but named only 3 of the 20 merchants. Innocent merchants are never named because no two merchants share a decoy.

**What this shows**

- **Stolen IDs, flawed API:** decoys caught slow and rotating attackers that both limits missed. Stolen IDs work there, so there are few "not found" replies to count.
- **Guessing, or a secure API:** counting "not found" replies works better against an attacker who stays on one address. Do that first.
- **Rotating attackers:** decoys were the only one of the three that caught them.
- **Small thefts are mostly missed:** an attacker who tried only 10 stolen IDs was caught 10% of the time.
- An attacker who only touches IDs they already own is never caught.
- Customers mistype sequential IDs into decoys, but this did not happen with UUIDs.

Checking who owns each record is the real fix for the flawed API. Decoys are a warning for when that check is missing.

The limits are 60 requests a minute and 20 "not found" replies an hour, both per address. Different limits give different results. All detectors stay quiet for 10 minutes after an alert. "Predicted" is `1 - (1 - share)^300`.

## Try the demo

Two small programs, both limited to your own computer: a flawed bank API protected by TungTrip, and an attacker using a stolen list of transfer IDs.

```sh
# Terminal 1: the bank. WEBHOOK_URL is optional and takes a Discord or Slack webhook.
WEBHOOK_URL='https://discord.com/api/webhooks/...' go run ./cmd/bank

# Terminal 2: a normal customer first, then the attacker.
go run ./cmd/attacker -ids customer.txt -probe=false   # no alerts
go run ./cmd/attacker                                  # alerts
curl http://127.0.0.1:8080/metrics
```

At startup the bank writes `leaked.txt`, the stolen lists of merchants 1 to 3, and `customer.txt`, one honest merchant's own IDs. The attack should name `merchant-1`, `merchant-2` and `merchant-3`, plus `old-config-key` and `manual-settlement`.

Repeats stay quiet for 10 minutes, so restart the bank before running the attack again. Treat the webhook address like a password and never commit it.

## Run the experiment

Needs Go 1.22 or later and nothing else.

```sh
go test ./...
go run ./cmd/experiment   # takes about 5 minutes
```

The random seeds are fixed, so you should get the same numbers.

## Use it

```go
handler := tungtrip.New(tungtrip.Config{
	DecoyIDs:   map[string]string{"100234": "transfer-id-07"},
	DecoyPaths: map[string]string{"/internal/settlements/manual": "manual-settlement"},
	DecoyKeys:  map[string]string{"pk_old_partner": "old-config-key"},

	Alert:   tungtrip.Background(100, sendToSlack), // your function
	OnTouch: func(a tungtrip.Alert) { touches.Add(a.Kind, 1) }, // your metrics, here an expvar.Map
}, api)
```

You pass two Go functions, each receiving a `tungtrip.Alert`:

- `Alert` runs on the first touch per source and decoy, then at most once every 10 minutes. Use `tungtrip.JSONAlerts(os.Stdout)` to write JSON lines.
- `OnTouch` is optional and runs on every touch, so metrics show the full volume.

Both run during the request. Wrap anything slow in `Background`, which drops and logs alerts when its queue is full rather than delay a payment. If your function panics, the request still goes through.

The functions are set in code. Nothing in a request can choose or change them.

The middleware sees the path, query and API key. For an ID anywhere else, such as a request body, call `Check` after reading it:

```go
func refund(w http.ResponseWriter, r *http.Request) {
	// ... decode the body ...
	tungtrip.Check(r, body.TransferID)
	// ... carry on as normal ...
}
```

`Check` returns nothing on purpose, so a handler cannot treat a decoy differently and give it away.

Setting up decoys:

- **IDs:** reserve them so they are never given to a customer.
- **Endpoints:** register the path in your API and make it always deny access. The middleware only watches it.
- **Keys:** never give them any access. Bearer, Basic (username) and `X-API-Key` are checked.
- Never put decoys in live payment tables, or in a file that a merchant or partner reconciles against. A fake row would break their totals. Use internal copies, such as backups and logs.
- Give each source its own decoy names, so an alert says where the leak came from.
- Keep the real list out of your repository.

The experiment above tests decoy IDs only.

## Limits

- It checks request bodies only where your handler calls `Check`.
- With random IDs it helps only if a decoy is in the data that leaked. The 1% share is an assumption, and an attacker who avoids the decoys is missed.
- Behind a proxy it reports the proxy's address.
- Company scanners, testers and bulk exports can trigger decoys.
- The attackers are scripts. They do not show that this stops AI-driven tools such as ARTEX.
- The false alarm rate depends on made-up customer behaviour: 1% of requests contain a mistyped ID.

## Related work

[artex-detection-kit](https://github.com/BLuef0x27/artex-detection-kit) has a separate fake payments portal. [agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) has cloud decoys and detection rules.
