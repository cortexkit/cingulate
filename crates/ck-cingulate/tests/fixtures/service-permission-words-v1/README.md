# The words of Service Connections' permissions

`list.json` is copied verbatim from Service Connections' samples: a reply to
`permissions.list` with invented rows that uses each of its sentences for a permission at
least once, with the facts behind them in `words`. Three rows have no `words`, because a
name was cut, a bot's login isn't known, or too many repositories belong to it. A test
serves the list to an app and expects every text and its words unchanged.
