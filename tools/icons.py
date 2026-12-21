"""Generate desktop icons and the website logo on macOS with librsvg and iconutil."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "desktop/assets"


def render(svg, size, path):
    subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), "-o", path],
                   input=svg.encode(), check=True)


def tray(left, right, template):
    # 18 pt canvas. The 160 degree smile shares the connected U's radius and center.
    ink = "black" if template else "#b0fff1"
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 18 18">'
    if not template:
        svg += '<rect width="18" height="18" rx="4" fill="#09254b"/>'
        svg += '<g transform="translate(1 1) scale(.888889)">'
    for x, solid in [(3, left), (15, right)]:
        style = f'r="2.65" fill="{ink}"' if solid else f'r="2" fill="none" stroke="{ink}" stroke-width="1.5"'
        svg += f'<circle cx="{x}" cy="4" {style}/>'
    arc = "M3 6V9.5a6 6 0 0 0 12 0V6" if left and right else "M3.09115 10.54189a6 6 0 0 0 11.8177 0"
    svg += f'<path d="{arc}" fill="none" stroke="{ink}" stroke-width="2.4" stroke-linecap="round"/>'
    return svg + ('</svg>' if template else '</g></svg>')


def main():
    artwork = (ASSETS / "Icon.svg").read_text()
    (ROOT / "website/logo.svg").write_text(artwork)
    render(artwork, 1024, ASSETS / "Icon.png")
    # Legacy ICNS includes the macOS optical margin. Windows uses the full artwork.
    mac = artwork.replace('viewBox="0 0 100 100"', 'viewBox="-12.5 -12.5 125 125"')
    with tempfile.TemporaryDirectory() as tmp:
        icons = Path(tmp) / "AppIcon.iconset"
        icons.mkdir()
        for pt in (16, 32, 128, 256, 512):
            for scale in (1, 2):
                suffix = "@2x" if scale == 2 else ""
                render(mac, pt * scale, icons / f"icon_{pt}x{pt}{suffix}.png")
        subprocess.run(["iconutil", "-c", "icns", icons, "-o", ASSETS / "AppIcon.icns"], check=True)
    for prefix, size in [("Tray", 72), ("TrayColor", 32)]:
        for name, left, right in [("Idle", False, False), ("Busy", True, False),
                                  ("BusyRight", False, True), ("Connected", True, True)]:
            svg = tray(left, right, prefix == "Tray")
            render(svg, size, ASSETS / f"{prefix}{name}.png")
            if prefix == "Tray":
                (ASSETS / f"Tray{name}.svg").write_text(svg.replace("black", "currentColor") + "\n")


if __name__ == "__main__":
    main()
