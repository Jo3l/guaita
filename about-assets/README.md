# about-assets

The media of the panel's **About** intro: the bitmap font sheet, the orb, the CRT overlay and the
music track. It lives here, outside `panel/`, on purpose.

- **It is not shipped in the image.** The installation has to fit on a router, so these ~2.2 MB
  never reach `/usr/share/guaita/panel`; the panel fetches them at runtime from this repository
  through jsDelivr (`panel/utils/constants.ts` → `ABOUT_MEDIA_BASE`), pinned to the release tag with
  the branch as the fallback.
- **Nothing else imports it.** The About tab is the only consumer, it starts paused and silent, and
  when the request fails — a box with no route out, or jsDelivr unreachable — the scene keeps
  running without the font, the orb and the CRT: a starfield with a plain orb. The rest of the panel
  never touches the network for this.
- **Do not move it into `panel/public/` again.** `nuxi generate` copies that tree into the image, and
  a file here costs nothing there. `.dockerignore` keeps this directory out of the build context too.

Served paths, for reference:

```
https://cdn.jsdelivr.net/gh/Jo3l/guaita@v<version>/about-assets/images/chrome32x32font.gif
https://cdn.jsdelivr.net/gh/Jo3l/guaita@v<version>/about-assets/images/orb.png
https://cdn.jsdelivr.net/gh/Jo3l/guaita@v<version>/about-assets/images/crt_jo3l.png
https://cdn.jsdelivr.net/gh/Jo3l/guaita@v<version>/about-assets/music/MASK_III_VENOM_Strikes_Back.m4a
```
