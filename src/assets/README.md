# Callback brand assets

`fonts/FeatureMono-Medium.ttf` is copied byte-for-byte from the supplied
`nonFeature/site` source (`src/assets/fonts/FeatureMono-Medium.ttf`). It is used
only for the nonFeature wordmark, as in that site's drawer and footer.

The original font's embedded attribution is retained: **Sia Vrublevskaya**,
**HSE ART AND DESIGN SCHOOL**. See the accompanying
[license notice](fonts/LICENSE-FeatureMono.txt), which says the font is
distributed under a Creative Commons license without specifying a variant or
version. The required attribution is: **Feature Mono developed by Anastasia Vrublevskaya at HSE ART AND DESIGN SCHOOL**.

Manrope Latin/Cyrillic is supplied by the pinned `@fontsource-variable/manrope`
package (SIL Open Font License 1.1). The callback build embeds both font families
and the required Feature Mono attribution in the generated response.

Icons are the unchanged Material Icons Outlined SVG assets from the pinned
`@material-design-icons/svg` package (Apache-2.0).
The build includes their license texts in the self-contained response. Neither
fonts nor icons require browser requests to an external domain. The recovery
link is native HTML and does not require JavaScript.
