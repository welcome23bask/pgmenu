import AppKit
import Vision

let url = URL(fileURLWithPath: CommandLine.arguments[1])
let request = VNRecognizeTextRequest()
request.recognitionLevel = .accurate
try VNImageRequestHandler(url: url).perform([request])
let lines = request.results?.compactMap { $0.topCandidates(1).first?.string } ?? []
let text = lines.joined(separator: "\n")
print(text)
if !text.lowercased().contains("pgmenu loaded") {
    fputs("Loading alert not found in captured simulator screen.\n", stderr)
    exit(1)
}
