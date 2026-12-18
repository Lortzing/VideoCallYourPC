import Foundation

@main struct RouteEndpointCheck {
    static func main() {
        var count = 0
        while let line = readLine() {
            count += 1
            let row = line.components(separatedBy: " ")
            guard row.count == 2, let url = URL(string: row[0]) else { exit(1) }
            let actual = try? PairedRouteStore.canonicalEndpoint(url)
            guard (actual ?? "-") == row[1] else {
                print("Swift endpoint mismatch at case \(count)")
                exit(1)
            }
        }
        guard count > 0 else { exit(1) }
        print("Swift endpoint cases passed: \(count)")
    }
}
