# Sample investigation

On 1 November 2026, the fictional account `alice` logged in successfully
from `192.0.2.10` after five failed attempts from the same IP. The repeated
failures alert fired on the fifth failure. The success after failures alert
added the later successful login to the evidence.

## Timeline (UTC)

| Time | Event | CSV row |
|---|---|---|
| 10:00:00 | Failed login | 2 |
| 10:00:30 | Failed login | 3 |
| 10:01:30 | Failed login | 5 |
| 10:02:00 | Failed login | 6 |
| 10:02:30 | Fifth failed login triggers the repeated failures rule | 7 |
| 10:03:00 | Successful login triggers the success after failures rule | 8 |

Both alerts refer to the same sequence, so I would investigate them
together. The five failures all targeted one account, which explains why
the password spraying rule did not fire.

## Triage assessment

I would review the successful login first. The sequence is consistent with
a user correcting a mistyped password or an unauthorised party gaining
access. The sample records the account, IP, time and result. Device
information, MFA results and activity after sign-in would help distinguish
between those explanations.

1. Check the identity provider's sign-in record for the authentication
   method, MFA result and device associated with the successful login.
2. Compare the device and source network with recent sign-ins for the
   account. Check for relevant activity involving the same source IP.
3. Review what the session did after sign-in. Escalate if the user denies
   the activity or if the session shows unexpected changes or access.

## Reproduce the alert

From the repository root, run:

```bash
python3 authlog_detect.py data/sample.csv --format json
```

Open the `success_after_failures` result to see the six supporting events.
