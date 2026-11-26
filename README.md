# warrior-scan-feed

Compacte spiegel van de [Wordfence Intelligence](https://www.wordfence.com/threat-intel/)
scanner-feed, voor Warrior-scan Lite.

Een GitHub Action haalt elke nacht om 03:20 UTC de volledige feed op, laat
`build-feed.mjs` die omzetten naar 256 NDJSON-emmers plus een `manifest.json` met een
sha256 per emmer, en pusht het resultaat als losse commit naar de branch `data`. Die
branch wordt elke keer overschreven, zodat de repo niet groeit.

De emmer is bepaald door de eerste twee tekens van de uuid van een record. Een nieuw
kwetsbaarheidsrecord raakt daardoor precies een emmer, en de afnemer verwerkt alleen
de emmers waarvan de sha256 is veranderd.

Het manifest staat op:

```
https://raw.githubusercontent.com/orange-warriors/warrior-scan-feed/data/manifest.json
```

Deze repo bevat geen kwetsbaarheidsgegevens in de broncode en raakt geen enkele
database aan. De API-sleutel staat als repository-secret `WORDFENCE_API_KEY` en komt
nergens in de uitvoer terecht.

Kwetsbaarheidsinformatie: Copyright 2012-2026 Defiant Inc. Defiant verleent een
eeuwigdurende, wereldwijde, niet-exclusieve, kosteloze en onherroepelijke licentie om
deze informatie te verveelvoudigen en te verspreiden, op voorwaarde dat elke kopie
een hyperlink naar het betreffende kwetsbaarheidsrecord bevat en deze vermelding
reproduceert.
[Licentievoorwaarden](https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/)
