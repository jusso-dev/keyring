// Off-screen compositor. Coordinates in the edit are 1920x1080 pixels.
// The shader lights the mark. Core Text and the real 3x console captures sit above it.
import AppKit
import CoreText
import Metal

let directory = URL(fileURLWithPath: CommandLine.arguments[1])
let device = MTLCreateSystemDefaultDevice()!
let source = try String(contentsOfFile: "scripts/film/studio.metal", encoding: .utf8)
let library = try device.makeLibrary(source: source, options: nil)
let pipeline = try device.makeComputePipelineState(function: library.makeFunction(name: "studio")!)
let queue = device.makeCommandQueue()!
let width = 1920, height = 1080, rowBytes = width * 4
let buffer = device.makeBuffer(length: rowBytes * height, options: .storageModeShared)!
let desc = MTLTextureDescriptor.texture2DDescriptor(pixelFormat: .bgra8Unorm, width: width, height: height, mipmapped: false)
desc.usage = .shaderWrite
desc.storageMode = .shared
let texture = buffer.makeTexture(descriptor: desc, offset: 0, bytesPerRow: rowBytes)!
let cs = CGColorSpace(name: CGColorSpace.sRGB)!
let bitmap = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
let c = CGContext(data: buffer.contents(), width: width, height: height, bitsPerComponent: 8,
                  bytesPerRow: rowBytes, space: cs, bitmapInfo: bitmap)!
c.translateBy(x: 0, y: 1080)
c.scaleBy(x: 1, y: -1)
c.interpolationQuality = .high

func stage(_ t: Double, _ x: Double, _ y: Double, _ size: Double,
           _ yaw: Double, _ pitch: Double, _ roll: Double, _ opacity: Double,
           _ brightness: Double = 1, _ exposure: Double = 1) {
    let params = [x,y,size,t,yaw,pitch,roll,opacity,x,y,brightness,exposure].map(Float.init)
    let work = queue.makeCommandBuffer()!
    let draw = work.makeComputeCommandEncoder()!
    draw.setComputePipelineState(pipeline)
    draw.setTexture(texture, index: 0)
    draw.setBytes(params, length: params.count * 4, index: 0)
    draw.dispatchThreads(MTLSize(width: width, height: height, depth: 1),
                         threadsPerThreadgroup: MTLSize(width: 16, height: 8, depth: 1))
    draw.endEncoding()
    work.commit()
    work.waitUntilCompleted()
    precondition(work.status == .completed)
}

func color(_ hex: Int, _ alpha: Double = 1) -> CGColor {
    CGColor(srgbRed: Double(hex >> 16) / 255, green: Double((hex >> 8) & 255) / 255,
            blue: Double(hex & 255) / 255, alpha: alpha)
}
let white = color(0xf9fbff), blue = color(0x83daff), muted = color(0xb6c9e4)
func clamp(_ x: Double) -> Double { min(1, max(0, x)) }
func ease(_ t: Double, _ start: Double, _ duration: Double) -> Double {
    let x = clamp((t - start) / duration)
    return x * x * x * (10 + x * (-15 + x * 6))
}
func rise(_ t: Double, _ start: Double, _ duration: Double = 0.76) -> Double {
    1 - pow(1 - clamp((t - start) / duration), 4)
}
var alpha = 1.0
func layer(_ opacity: Double = 1, _ draw: () -> Void) {
    if opacity <= 0 { return }
    c.saveGState()
    let previous = alpha
    alpha *= opacity
    c.setAlpha(alpha)
    draw()
    alpha = previous
    c.restoreGState()
}
func box(_ rect: CGRect, _ radius: Double, _ fill: CGColor, _ stroke: CGColor? = nil, _ line: Double = 1) {
    let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
    c.addPath(path)
    c.setFillColor(fill)
    if let stroke {
        c.setLineWidth(line)
        c.setStrokeColor(stroke)
        c.drawPath(using: .fillStroke)
    } else { c.fillPath() }
}

// Text positions use the baseline, so the type stays still as words change.
func text(_ value: String, _ x: Double, _ y: Double, _ size: Double, _ ink: CGColor = white,
          _ weight: NSFont.Weight = .semibold, align: Double = 0, mono: Bool = false, tracking: Double = 0) {
    let font = mono ? NSFont.monospacedSystemFont(ofSize: size, weight: weight)
                    : NSFont.systemFont(ofSize: size, weight: weight)
    let line = CTLineCreateWithAttributedString(NSAttributedString(string: value, attributes: [
        .font: font, .foregroundColor: NSColor(cgColor: ink)!, .kern: tracking,
    ]))
    let w = CTLineGetTypographicBounds(line, nil, nil, nil)
    c.saveGState()
    c.translateBy(x: x - w * align, y: y)
    c.scaleBy(x: 1, y: -1)
    c.textMatrix = .identity
    c.textPosition = .zero
    CTLineDraw(line, c)
    c.restoreGState()
}
func title(_ words: String, _ x: Double, _ baseline: Double, _ size: Double, _ progress: Double,
           _ ink: CGColor = white, align: Double = 0, weight: NSFont.Weight = .semibold) {
    layer(progress) {
        c.clip(to: CGRect(x: 0, y: baseline - size, width: 1920, height: size * 1.29))
        text(words, x, baseline + (1 - progress) * size * 0.89, size, ink, weight, align: align, tracking: -size * 0.025)
    }
}

func read(_ file: String) -> CGImage {
    let url = URL(fileURLWithPath: file)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let img = CGImageSourceCreateImageAtIndex(src, 0, [kCGImageSourceShouldCacheImmediately: true] as CFDictionary)
    else { fatalError("Missing capture " + file) }
    return img
}
let logo = read("docs/images/keyring-logo.png")
func image(_ img: CGImage, _ dest: CGRect) {
    c.saveGState()
    c.translateBy(x: dest.minX, y: dest.maxY)
    c.scaleBy(x: 1, y: -1)
    c.draw(img, in: CGRect(origin: .zero, size: dest.size))
    c.restoreGState()
}
func brand() {
    image(logo, CGRect(x: 96, y: 63, width: 64, height: 64))
    text("Keyring", 174, 109, 40, white, .semibold, tracking: -1)
}

let pages = ["home", "search", "compare", "set", "expiry", "audit", "actor"] + (0...8).map { "query\($0)" }
let shots = Dictionary(uniqueKeysWithValues: pages.map {
    ($0, read(directory.appendingPathComponent($0 + ".png").path))
})

// The camera moves in CSS pixels over the actual console. Overlays share its transform.
func screen(_ name: String, _ frame: CGRect, _ cx: Double, _ cy: Double, _ scale: Double,
            overlay: () -> Void = {}) {
    c.saveGState()
    let mask = CGPath(roundedRect: frame, cornerWidth: 24, cornerHeight: 24, transform: nil)
    c.setShadow(offset: CGSize(width: 0, height: -20), blur: 42, color: color(0x00000c, 0.42))
    box(frame.insetBy(dx: -7, dy: -7), 30, color(0x9ecaff, 0.19), color(0xbad8ff, 0.43), 1.5)
    c.setShadow(offset: .zero, blur: 0)
    c.addPath(mask)
    c.clip()
    c.translateBy(x: frame.midX - cx * scale, y: frame.midY - cy * scale)
    c.scaleBy(x: scale, y: scale)
    image(shots[name]!, CGRect(x: 0, y: 0, width: 1280, height: 1000))
    overlay()
    c.restoreGState()
}

func focus(_ r: CGRect, _ p: Double, _ tint: Int = 0x0065ed) {
    if p <= 0 { return }
    let rect = r.insetBy(dx: -5 * (1 - p), dy: -5 * (1 - p))
    box(rect, 5, color(tint, 0.06 * p), color(tint, p), 2.1)
}
func pointer(_ x: Double, _ y: Double, _ click: Double, _ alpha: Double) {
    layer(alpha) {
        c.translateBy(x: x, y: y)
        if click > 0 && click < 1 {
            let r = 6 + 22 * click
            box(CGRect(x: -r, y: -r, width: 2*r, height: 2*r), r,
                color(0x3388ff, 0.2 * (1-click)), color(0x218dff, 1-click), 1.6)
        }
        let s = 1 - sin(.pi * click) * 0.22
        c.scaleBy(x: s, y: s)
        c.setShadow(offset: CGSize(width: 0, height: -2), blur: 4, color: color(0x000000, 0.38))
        c.move(to: .zero)
        for (x,y) in [(1,21),(6,16),(10,24),(14,22),(10,14),(18,14)] {
            c.addLine(to: CGPoint(x: x, y: y))
        }
        c.closePath()
        c.setLineJoin(.round)
        c.setLineWidth(1.6)
        c.setStrokeColor(white)
        c.setFillColor(color(0x071023))
        c.drawPath(using: .fillStroke)
    }
}

func opening(_ t: Double) {
    let pull = rise(t, -0.12, 2.9)
    let turn = ease(t, 2.85, 1.53)
    let exit = ease(t, 6.66, 0.64)
    let x = 1390 - 1003 * turn
    let y = 491 + 19 * sin(t)
    stage(t, x, y, 405 + 435*(1-pull) - 77*turn + 112*exit,
          1.24 - 0.95*pull - 6.66*turn + 0.24*sin(t*0.96),
          -0.18 + 0.22*cos(t*1.16), 0.25*(1-pull) - 0.055*turn, 1-exit)
    if t < 3.6 {
        layer(1 - ease(t, 2.92, 0.36)) {
            brand()
            title("What’s missing", 103, 501, 128, rise(t, -0.46))
            title("in production?", 103, 640, 128, rise(t, 0.21), blue)
        }
    } else {
        layer(1 - exit) {
            title("Keyring", 802, 538, 190, rise(t, 3.78), white, weight: .bold)
            title("A self-hosted console for Azure Key Vault.", 810, 644, 49, rise(t, 4.13), muted, weight: .medium)
        }
    }
}

func header(_ t: Double, _ name: String, _ headline: String, _ index: Int) {
    let p = rise(t, 0, 0.55)
    layer(p) {
        text("0\(index)   /   \(name)", 960, 103 + 15*(1-p), 25, blue, .medium, align: 0.5, mono: true, tracking: 2.8)
    }
    title(headline, 960, 217, 88, rise(t, 0.05), white, align: 0.5)
}
func window(_ t: Double, _ length: Double) -> CGRect {
    let move = 1 - rise(t, 0, 0.74)
    let exit = ease(t, length - 0.34, 0.54)
    return CGRect(x: 126 + 36*move, y: 304 + 244*move - 45*exit, width: 1668 - 72*move, height: 686)
}

func home(_ u: Double) {
    header(u, "HOME", "See what’s in your vaults.", 1)
    let zoom = ease(u, 0.50, 1.05)
    let frame = window(u, 2.77).insetBy(dx: 221*zoom, dy: 0)
    screen("home", frame, 640 - 144*zoom, 263 - 52*zoom, 1.31 + 1.0*zoom) {
        focus(CGRect(x: 244, y: 98, width: 324, height: 25), ease(u, 1.43, 0.31))
    }
}

func search(_ u: Double) {
    header(u, "SEARCH", "Find a secret across vaults.", 2)
    let zoom = ease(u, 0.48, 0.80)
    let results = ease(u, 2.25, 0.92)
    let n = min(8, max(0, Int((u-0.76)*9)))
    let shot = u < 2.31 ? "query\(n)" : "search"
    let frame = window(u, 4.61).insetBy(dx: 0, dy: 127*(zoom - results))
    screen(shot, frame, 752 - 172*zoom - 62*results,
           256 - 7*zoom + 143*results, 1.60 + 0.82*zoom + 0.44*results) {
        focus(CGRect(x: 253, y: 385, width: 217, height: 38), ease(u, 3.10, 0.38))
    }
}

func compare(_ u: Double) {
    let detail = ease(u, 2.96, 1.02)
    header(u, "ENVIRONMENTS", "Compare dev, test and prod.", 3)
    let reveal = ease(u, 0.74, 1.03)
    let frame = window(u, 7.39).insetBy(dx: 0, dy: 87*reveal - 41*detail)
    screen("compare", frame, 640 + 112*reveal + 200*detail, 348 + 118*reveal + 50*detail,
           1.31 + 0.29*reveal + 1.08*detail) {
        focus(CGRect(x: 252, y: 529, width: 386, height: 83),
              ease(u, 1.87, 0.4) - ease(u, 2.86, 0.42))
        focus(CGRect(x: 648, y: 472, width: 155, height: 141),
              ease(u, 3.72, 0.4) - ease(u, 4.82, 0.39), 0x08804a)
        focus(CGRect(x: 809, y: 472, width: 155, height: 141),
              ease(u, 4.17, 0.4) - ease(u, 4.99, 0.39), 0x08804a)
        focus(CGRect(x: 970, y: 472, width: 177, height: 141),
              ease(u, 4.71, 0.4), 0xe02b43)
        let p = ease(u, 5.89, 0.96)
        pointer(1080 + p*128, 638 - p*65, clamp((u-7.02)/0.39), ease(u,5.72,0.41))
    }
}

func setValue(_ u: Double) {
    let p = rise(u, 0)
    let slide = ease(u, 0.77, 1.13)
    let frame = CGRect(x: 793+180*(1-p), y: 111, width: 1012, height: 858)
    screen("set", frame, 568, 340 + 121*slide, 1.56 + 0.05*slide) {
        focus(CGRect(x: 272, y: 671, width: 592, height: 40), ease(u, 1.75, 0.46))
        let move = ease(u, 1.45, 0.86)
        pointer(612 - 182*move, 737 - 46*move, clamp((u-2.32)/0.42), ease(u, 1.42, 0.5) - ease(u, 2.7, 0.38))
        if u > 2.41 && u.truncatingRemainder(dividingBy: 0.8) < 0.48 {
            box(CGRect(x: 286, y: 682, width: 1, height: 18), 0, color(0x17263c))
        }
    }
    title("Set only the", 104, 463, 103, rise(u, 0.06))
    title("prod value.", 104, 580, 103, rise(u, 0.21), blue)
    title("Leave dev and test unchanged.", 109, 678, 42, rise(u, 0.55), muted, weight: .medium)
}

func expiry(_ u: Double) {
    header(u, "EXPIRY", "See what expires next.", 4)
    let p = ease(u, 0.40, 1.13)
    let q = ease(u, 2.46, 0.98)
    let frame = window(u, 5.53).insetBy(dx: 0, dy: 99*p - 73*q)
    screen("expiry", frame, 752 - 204*p + 38*q, 284 + 22*p + 367*q,
           1.60 + 1.05*p - 0.27*q) {
        focus(CGRect(x: 451, y: 308, width: 194, height: 84),
              ease(u, 1.24, 0.42) - ease(u, 2.57, 0.4))
        focus(CGRect(x: 253, y: 753, width: 641, height: 38), ease(u, 3.39, 0.46))
    }
}

func audit(_ u: Double) {
    header(u, "AUDIT", "See who changed what.", 5)
    let p = ease(u, 0.52, 1.1)
    let q = ease(u, 2.41, 1.14)
    let move = ease(u, 2.36, 0.74)
    let expanded = u >= 3.22
    screen(expanded ? "actor" : "audit", window(u, 5.33), 640 + 112*p + 22*q, 306 + 138*p + 41*q,
           1.31 + 0.29*p + 0.59*q) {
        focus(CGRect(x: 403, y: 501, width: 747, height: expanded ? 60 : 40), ease(u, 1.72, 0.48))
        pointer(699 - 111*move, 590 - 69*move, clamp((u-3.13)/0.36), ease(u, 2.20, 0.35) - ease(u, 3.32, 0.38))
    }
}

func message(_ t: Double) {
    let u = t - 36.46
    let spin = ease(u, 3.12, 1.49)
    let p = rise(u, -0.26, 2.01)
    stage(t, 1398 - 19*spin, 465 + 17*p, 394 + 352*(1-p),
          -1.21 + 0.88*p + 6.68*spin, 0.27*cos(u), 0.13*sin(u*1.12), p, 0.92)
    brand()
    if t < 40.23 {
        layer(1 - ease(u, 3.28, 0.47)) {
            title("Sign in with", 101, 502, 126, rise(u, 0))
            title("Entra ID.", 101, 640, 126, rise(u, 0.16), blue)
            title("Azure still controls access.", 107, 758, 51, rise(u, 0.57), muted, weight: .medium)
        }
    } else {
        title("Keyring stores", 101, 487, 122, rise(u, 3.8))
        title("no secrets.", 101, 622, 122, rise(u, 4.01), blue)
        title("Values stay in Azure Key Vault.", 106, 751, 51, rise(u, 4.26), muted, weight: .medium)
    }
}
func endCard(_ t: Double) {
    let u = t - 44.07
    let p = rise(u, -0.1, 1.28)
    stage(t, 960, 223, 165 + 55*(1-p), 1.1*(1-p) + 0.21*sin(u), -0.14, 0, 1, 0.83)
    title("Keyring", 960, 578, 169, rise(u, 0.09), white, align: 0.5, weight: .bold)
    title("Open source. Self-hosted. Built for Azure Key Vault.", 960, 685, 47, rise(u, 0.42), muted, align: 0.5, weight: .medium)
    title("github.com/jusso-dev/keyring", 960, 818, 60, rise(u, 0.89), blue, align: 0.5)
    layer(rise(u, 1.41)) {
        text("Young Trizzy by Arulo  ·  Mixkit #416  ·  Edited under the Mixkit Stock Music Free License",
             960, 963, 32, muted, .regular, align: 0.5)
        text("Keyring is independent of Microsoft. Azure and Key Vault are trademarks of Microsoft.",
             960, 1010, 30, muted, .regular, align: 0.5)
    }
}

func poster() {
    stage(5.8, 421, 278, 214, -0.28, -0.13, 0, 1)
    text("Keyring", 421, 686, 160, white, .bold, align: 0.5, tracking: -4)
    text("A self-hosted console", 421, 794, 56, muted, .medium, align: 0.5)
    text("for Azure Key Vault.", 421, 862, 56, blue, .medium, align: 0.5)
    screen("home", CGRect(x: 830, y: 246, width: 1000, height: 588), 496, 211, 1.92)
    c.flush()
}

func frame(_ t: Double) {
    if t < 7.14 { opening(t) }
    else if t < 36.46 {
        stage(t, 960 + 560*cos(t*0.47), 850, 0, 0, 0, 0, 0, 0.84)
        switch t {
        case ..<9.91: home(t - 7.14)
        case ..<14.52: search(t - 9.91)
        case ..<21.91: compare(t - 14.52)
        case ..<25.60: setValue(t - 21.91)
        case ..<31.13: expiry(t - 25.6)
        default: audit(t - 31.13)
        }
    } else if t < 44.07 { message(t) }
    else { endCard(t) }
    if t >= 51.15 {
        box(CGRect(x: 0, y: 0, width: 1920, height: 1080), 0, color(0x000000, ease(t, 51.15, 0.53)))
    }
    c.flush()
}

if CommandLine.arguments.count > 2 {
    for second in CommandLine.arguments.dropFirst(2) {
        if second == "cover" { poster() } else { frame(Double(second)!) }
        let url = directory.appendingPathComponent(second + ".png")
        let dest = CGImageDestinationCreateWithURL(url as CFURL, "public.png" as CFString, 1, nil)!
        CGImageDestinationAddImage(dest, c.makeImage()!, nil)
        precondition(CGImageDestinationFinalize(dest))
    }
} else {
    for i in 0..<3102 {
        autoreleasepool {
            frame(Double(i) / 60)
            let data = Data(bytesNoCopy: buffer.contents(), count: rowBytes * height, deallocator: .none)
            FileHandle.standardOutput.write(data)
        }
    }
}
