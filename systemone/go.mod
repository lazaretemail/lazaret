// A standalone module, for the same reason telemetry is one.
//
// services/ml must be able to use this client without taking on the root module, which
// carries the whole MQL engine, the MDM types and the EML parser. The per-service go.mod
// split exists to stop dependency graphs leaking between the library and the services,
// and that applies in both directions.
//
// It has no requirements and should keep none: this is a JSON client over net/http.
module github.com/lazaretemail/lazaret/systemone

go 1.26.0
