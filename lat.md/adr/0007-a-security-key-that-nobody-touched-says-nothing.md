# A security key that nobody touched says nothing

The security key gives no answer to two requests, as a real security key that nobody touched gives none.

Chromium reads an answer to a request that asks for user presence as "the user touched this key". So the answer `NoCredentials` ended a login for every security key of the computer, and a passkey on a phone or on another security key could not log in while the bridge ran. A real security key that nobody touched gives no answer, so kessl gives none to two requests: a login that asks for user presence and finds no passkey, and the touch request of Chromium, which only reports a failure after the touch. These are the only requests that an unlocked server does not answer at once, against [[0003-an-unlocked-server-answers-without-asking|ADR-0003]]. A browser no longer reports a failure of the security key that needs a touch first.
