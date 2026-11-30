# Review Packet Reader

A dependency-free static application for opening a private review packet in a browser. The encrypted packet is fetched from the same origin. A complete review link supplies a decryption key in the URL fragment. The viewer removes that fragment from the address bar, verifies the archive and individual files, and provides a local source preview and ZIP download.

Opening the site without a complete review link displays a locked page. Completed downloads are ordinary files on the reader’s device. Anyone given the full review link can use it.
