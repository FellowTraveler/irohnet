# IrohNet animated field guide

**14 chapters · 3:28 · 1440 × 810 vector canvas**

## Watch

Open `irohnet-walkthrough.html` in a modern desktop browser. The complete guide runs offline; play/pause, previous/next chapter, scrubber, restart, loop, fullscreen, captions and copyable configuration examples are included. It respects reduced-motion preferences by initially pausing. The standalone `irohnet-explainer.svg` uses native SMIL animation only, with a static intro for reduced-motion viewers. It loops automatically. Both files are editable text. No third-party libraries are required for playback.

`irohnet-readme-preview.gif` is an 18-second excerpt of six chapters. `irohnet-readme-preview.mp4` is the same excerpt as a video (not the complete walkthrough). The preview jumps between excerpts, so its on-screen chapter numbers and progress bar intentionally refer to the full walkthrough. `irohnet-walkthrough-poster.png` and `irohnet-chapter-contact-sheet.png` are static preview images. `SETUP-REFERENCE.md` contains the illustrative commands and config. `CHAPTERS.md` is the text transcript. The complete walkthrough is silent, with written explanations rather than voice-over.

## GitHub integration

Copy the assets into `docs/animation/`. For a GitHub README, use the GIF to avoid depending on SVG animation support or scripts in GitHub's image rendering context. For an interactive web player, publish the HTML file using GitHub Pages or another static host. The actual Pages URL depends on how Pages is configured; don't invent one. Until then, link to the HTML or SVG as repository files with a note to download and open them locally.

```markdown
## See IrohNet in action

![18-second IrohNet animated preview](docs/animation/irohnet-readme-preview.gif)

[Full animated SVG](docs/animation/irohnet-explainer.svg) · [Interactive walkthrough (download and open in browser)](docs/animation/irohnet-walkthrough.html) · [Setup reference](docs/animation/SETUP-REFERENCE.md)
```

If Pages is enabled and you have its real published URL, link the preview GIF to the hosted HTML file instead.

## Rebuild and customize

The SVG is the single source for all animation visuals. Edit it directly or modify the Python generator in `source/build_svg.py`. `source/build_player.py` embeds the SVG and produces the player, chapter transcript and setup reference. Run both with Python 3, in that order. The optional `source/render_preview.py` uses Playwright, Chromium and FFmpeg to seek representative frames and encode GIF/MP4. Update the Chromium executable path for your machine. No third-party agent skill was installed or executed: the original animation implements ideas from the researched skills below.

## Skills and references researched

- [animated-svg](https://github.com/omkamal/animated-diagrams-skill) — cinematic semantic SVG / GSAP choreography and deterministic video rendering.
- [Animated Technical Illustrations](https://github.com/shivaylamba/animated-technical-illustrations) — progressive researched chapter-based explainers.
- [AnimDiagram](https://github.com/praveenvijayan/animdiagram) — synchronized moving packets and SVG timeline patterns.
- [Living Canvas](https://github.com/shouvik12/living-canvas) — animated README heroes.
- [Dashmotion](https://github.com/csthink/dashmotion) — self-contained animated technical diagrams.
- [SVG Motion Cookbook](https://github.com/WaterTian/svg-motion-cookbook) — script-free native SVG motion patterns.
- [MDN SVG animation with SMIL](https://developer.mozilla.org/en-US/docs/Web/SVG/Guides/SVG_animation_with_SMIL) — native attribute and motion-path animation.
- [MDN SVG as an image](https://developer.mozilla.org/en-US/docs/Web/SVG/Guides/SVG_as_an_image) — image-context restrictions.

## Technical basis and validation

Based on [FellowTraveler/irohnet commit 4a91b2e](https://github.com/FellowTraveler/irohnet/commit/4a91b2ed19522f13979bf97507ec594d3edca41e), project README, Rust modules, security model and deployment docs. The guide focuses on signed-bundle mode, not static mode. Commands and identifiers are illustrative; use the original documentation for real deployment. Browser-checked each chapter's opacity at a representative timestamp, visually inspected the contact sheet, tested chapter navigation and timeline seeking. SVG-in-README animation is host/browser dependent and was not tested in a live GitHub README. No VPN test or security audit was performed. The GitHub repository itself was not modified.
