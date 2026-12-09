// This go.mod only fences extension/ off from the bwv module: npm packages in
// node_modules can ship .go files (flatted does), which "go test ./..." and
// golangci-lint at the repository root would otherwise build.
module github.com/notapipeline/bwv/extension
