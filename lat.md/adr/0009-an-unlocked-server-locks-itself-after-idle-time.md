# An unlocked server locks itself after idle time

An unlocked server locks itself after its idle time with no use of an entry, so the consent of one unlock ends.

An unlocked server holds the server key in memory and answers without asking the owner, which [[0003-an-unlocked-server-answers-without-asking|ADR-0003]] decided. A server that was unlocked once stayed unlocked until someone locked it or it stopped. Now a server locks itself after its idle time with no use of an entry, the way a password manager does, so the consent of one unlock ends. The idle time is 10 minutes unless the owner gives another one, and `never` turns the idle lock off. A vault with no PIN has no idle lock, because its server would unlock again by itself.

Only a use starts the idle time again. A request for the status, a request that the server refuses, and a CTAP request that uses no passkey do not. So a client that shows the status, and a browser that asks every security key what it can do, keep no server unlocked.

The server library starts no timer, because the same library must run on Cloudflare Workers, where nothing runs between two requests. It takes the time from its host and looks before it answers each request. A host that can run a timer calls the same check from it. The Linux binary does that once each second, so the server key leaves the memory one second after the idle time at the latest. We rejected a timer in the library, which is the usual design on Linux, because Workers would then need a second library.

## Consequences

On a host with no timer, the server key stays in memory after the idle time until the next request arrives or the host ends the process. The server answers no request from it: the first request after the idle time finds a locked server.

A service that unlocks at its start with the variable `KESSL_PIN` locks itself after the idle time too, and then it waits for the owner. A machine that must answer with no person there needs `--lock-after never`.
