// swift-tools-version: 5.9
import PackageDescription

// Give CodeQL's Swift autobuilder a target without running the film renderer.
let package = Package(
    name: "KeyringFilm",
    platforms: [.macOS(.v13)],
    targets: [
        .executableTarget(
            name: "KeyringFilm",
            path: "scripts/film",
            exclude: ["capture.mjs", "render.sh", "studio.metal"],
            sources: ["main.swift"]
        )
    ]
)
