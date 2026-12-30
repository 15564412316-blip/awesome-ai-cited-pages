# When an AI mention rate rises but fewer answers name the client

A client sees a weekly chart move from 60% to 75%. Should you expand the content budget? Run this check before that call. The page audits in this repository show what crawlers can read. A mention rate comes from a separate set of observed answers.

## Try the two-row test

Copy this synthetic example into a UTF-8 file called `weekly.csv`. No client data is needed.

```csv
client,from,to,named,answers
Example Bikes,2026-11-02,2026-11-08,60,100
Example Bikes,2026-11-09,2026-11-15,45,60
```

Count each answer once, even if it names the brand three times. Keep a separate measure for citations that link to the client.

| Check | Week 1 | Week 2 | Change |
|---|---:|---:|---:|
| Recorded answers | 100 | 60 | −40 |
| Answers naming the client | 60 | 45 | −15 |
| Mention rate | 60% | 75% | +15 percentage points |

In a spreadsheet, divide column D by E for each row. You can also [review the CSV in your browser](https://citepeel.com/proposal?utm_source=github&utm_medium=referral&utm_campaign=agency14&utm_content=worksheet) using our free CitePeel workspace. Choose the file under monitoring data and preview the brief. Check the numbers before approving any export.

## Explain the uncertainty

Suppose the first week included 60 runs on one engine and 40 on another. If the second engine went missing, we need to know how many of the original 60 mentions came from the first engine.

| Possible first week | First engine | Second engine | Same-engine change to week 2 |
|---|---:|---:|---:|
| A | 45/60 | 15/40 | 75% → 75% |
| B | 30/60 | 30/40 | 50% → 75% |
| C | 54/60 | 6/40 | 90% → 75% |

All three rows produce the same published first-week total. The underlying direction could be flat, positive or negative.

## Copy into the client brief

> We saw 45 mentions in 60 answers, down from 60 in 100. The rate rose by 15 percentage points. We’ll hold the budget steady until we can compare the same questions on the same engines.

- **Measurement lead** — Match question, engine, region, weekday and run settings. Reconcile retained and excluded counts with both totals.
- **Account lead** — Report the matched rates next to the overall rates. If the logs are missing, mark the comparison inconclusive.
- **Content lead** — If a gap persists, inspect one repeated answer and verify its linked source before proposing a page edit. Agree on a comparison page, a business metric and a review date.

Keep client exports off public repositories. Share only synthetic data when reporting an import problem.
