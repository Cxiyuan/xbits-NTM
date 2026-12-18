module github.com/Cxiyuan/xbits-NTM/poc/xbits-kafka-connector-gateway

go 1.27.5

require (
	github.com/Cxiyuan/xbits-NTM/poc/platform-trust v0.0.0
	github.com/twmb/franz-go v1.22.4
)

require (
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/pierrec/lz4/v4 v4.1.34 // indirect
	github.com/twmb/franz-go/pkg/kmsg v1.15.2 // indirect
)

replace github.com/Cxiyuan/xbits-NTM/poc/platform-trust => ../platform-trust
