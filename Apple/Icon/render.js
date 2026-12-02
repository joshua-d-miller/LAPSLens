// Renders AppIcon.svg (and AppIcon-small.svg for 16 and 32 px) into the
// AppIcon asset catalog. Run from the repo root: node Apple/Icon/render.js
const { chromium } = require("playwright");
const fs = require("fs"), path = require("path");
const here = __dirname;
const out = path.join(here, "../Shared/Assets.xcassets/AppIcon.appiconset");
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const images = [];
  for (const size of [16, 32, 128, 256, 512]) {
    for (const scale of [1, 2]) {
      const px = size * scale, file = `icon_${size}x${size}${scale === 2 ? "@2x" : ""}.png`;
      const svg = fs.readFileSync(path.join(here, px <= 32 ? "AppIcon-small.svg" : "AppIcon.svg"), "utf8");
      await page.setViewportSize({ width: px, height: px });
      await page.setContent(`<style>*{margin:0}svg{display:block;width:${px}px;height:${px}px}</style>${svg}`);
      await page.screenshot({ path: path.join(out, file), omitBackground: true });
      images.push({ filename: file, idiom: "mac", scale: `${scale}x`, size: `${size}x${size}` });
    }
  }
  fs.writeFileSync(path.join(out, "Contents.json"),
    JSON.stringify({ images, info: { author: "xcode", version: 1 } }, null, 2) + "\n");
  await browser.close();
})();
