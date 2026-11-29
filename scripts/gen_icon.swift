import AppKit
import SwiftUI

// Exact Apple HIG continuous-curvature macOS icon generator using native SwiftUI .continuous shape!
struct IconTileView: View {
    let image: NSImage
    let tileSize: CGFloat
    let cornerRadius: CGFloat

    var body: some View {
        ZStack {
            Image(nsImage: image)
                .resizable()
                .interpolation(.high)
                .scaledToFill()
                .frame(width: tileSize, height: tileSize)
                .clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
                // Crisp subtle top-to-bottom liquid glass specular inner rim
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .strokeBorder(
                            LinearGradient(
                                colors: [
                                    Color.white.opacity(0.85),
                                    Color.white.opacity(0.22),
                                    Color(red: 0.72, green: 0.80, blue: 0.90).opacity(0.35)
                                ],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: max(1.5, tileSize * 0.004)
                        )
                )
        }
        .frame(width: tileSize, height: tileSize)
    }
}

struct FullMacIconView: View {
    let image: NSImage

    var body: some View {
        ZStack {
            // Apple HIG macOS icon grid: 824x824 continuous rounded rect (radius 185.4pt = 22.5%) inside 1024x1024
            IconTileView(image: image, tileSize: 824, cornerRadius: 185.4)
                .shadow(color: Color(red: 0.04, green: 0.10, blue: 0.16).opacity(0.26), radius: 22, x: 0, y: 16)
                .shadow(color: Color(red: 0.04, green: 0.10, blue: 0.16).opacity(0.14), radius: 6, x: 0, y: 4)
        }
        .frame(width: 1024, height: 1024)
    }
}

@MainActor
func renderView<V: View>(_ view: V, width: Int, height: Int, to url: URL) throws {
    let renderer = ImageRenderer(content: view)
    renderer.scale = 1.0
    renderer.proposedSize = ProposedViewSize(width: CGFloat(width), height: CGFloat(height))
    guard let cgImage = renderer.cgImage else {
        throw NSError(domain: "IconGen", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to render CGImage"])
    }
    let rep = NSBitmapImageRep(cgImage: cgImage)
    rep.size = NSSize(width: width, height: height)
    guard let png = rep.representation(using: .png, properties: [:]) else {
        throw NSError(domain: "IconGen", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to encode PNG"])
    }
    try png.write(to: url)
}

let args = CommandLine.arguments
guard args.count == 5 else {
    fputs("Usage: gen_icon <src> <icns_out> <mark_out> <preview_out>\n", stderr)
    exit(1)
}
let srcURL = URL(fileURLWithPath: args[1])
let icnsOut = args[2]
let markOut = URL(fileURLWithPath: args[3])
let previewOut = URL(fileURLWithPath: args[4])

guard let srcImg = NSImage(contentsOf: srcURL) else {
    fputs("Cannot open image: \(args[1])\n", stderr)
    exit(1)
}

MainActor.assumeIsolated {
    do {
        // 1. Export crisp 256x256 full-bleed mark (exact continuous corner) for in-window titlebar
        try renderView(IconTileView(image: srcImg, tileSize: 256, cornerRadius: 57.6), width: 256, height: 256, to: markOut)
        // 2. Export 1024x1024 Apple HIG icon canvas
        try renderView(FullMacIconView(image: srcImg), width: 1024, height: 1024, to: previewOut)
    } catch {
        fputs("Render error: \(error)\n", stderr)
        exit(1)
    }
}

// 3. Build iconset via sips + iconutil
let iconset = icnsOut + ".iconset"
let fm = FileManager.default
try? fm.removeItem(atPath: iconset)
try! fm.createDirectory(atPath: iconset, withIntermediateDirectories: true)

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, dim) in specs {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/sips")
    p.arguments = ["-z", "\(dim)", "\(dim)", previewOut.path, "--out", "\(iconset)/\(name)"]
    p.standardOutput = Pipe()
    p.standardError = Pipe()
    try! p.run()
    p.waitUntilExit()
}

let ic = Process()
ic.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
ic.arguments = ["-c", "icns", iconset, "-o", icnsOut]
try! ic.run()
ic.waitUntilExit()
try? fm.removeItem(atPath: iconset)
print("NATIVE_APPLE_SQUIRCLE_OK")
