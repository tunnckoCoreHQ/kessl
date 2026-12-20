# A locked server asks its owner for the PIN

A request that needs an entry makes a locked server ask its owner for the PIN, with the prompt of its host.

A locked server answered `423`, and the owner had to run `kessl unlock` in a terminal before a login in a browser worked. Now a request that needs an entry makes a locked server show a prompt for the PIN, and with the right PIN it unlocks and goes on with the same request, so the client sees only a slower answer. The prompt is a thing that the host gives, as the key protection is: the Linux binary runs a pinentry program, and a host with no screen gives none and answers `423` as before. We rejected a prompt in the bridge, because the bridge token unlocks no server, and because every other client would need a prompt of its own.

The unlock is still the one act of consent of [[0003-an-unlocked-server-answers-without-asking|ADR-0003]]. The PIN is the only kind of prompt today. The check of the system itself, such as a fingerprint, is a later kind: the type `Answer` gets a second variant for it.

## Consequences

A prompt makes a request slow, so every part on its path waits for a person.

- A request can wait as long as a person needs to type a PIN. So the bridge sends CTAPHID keepalive packets while its call to the server runs, and the bridge and the client `kessl` wait two minutes for an answer.
- One prompt shows at a time, and the requests that arrive wait for its answer. When the owner cancels, when no prompt shows, and after the third wrong PIN, the requests get `423`, and the server asks again only after 30 seconds. So a client that asks again and again does not fill the screen with prompts.
- A client that ends its request takes its prompt away. The bridge ends its call when the browser cancels, so the prompt goes away with the dialog of the browser.
