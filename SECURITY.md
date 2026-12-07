# Security

Please don't report security problems in public issues.

Email **licenses@serverkeel.com** with what you found, how to reproduce it and which version you run
(Settings › About, or `fleet-agent version`). We answer within two working days and credit you in the
changelog if you'd like.

The agent in this repository runs as root on managed servers. It dials out to the console over gRPC with
TLS and opens no ports. Every command it runs comes from the console, is tied to a signed-in person or a
saved automation, and is written to the console's hash-chained audit log.
