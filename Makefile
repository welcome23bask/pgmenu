APP := build/Payload/PGMenu.app
.PHONY: all
all:
	mkdir -p $(APP)
	xcrun --sdk iphoneos swiftc -parse-as-library -sdk "$$(xcrun --sdk iphoneos --show-sdk-path)" -target arm64-apple-ios15.0 -O PGMenu.swift -o $(APP)/PGMenu
	cp Info.plist $(APP)/Info.plist
	plutil -lint $(APP)/Info.plist
	cd build && rm -f PGMenu-unsigned.ipa && zip -qr PGMenu-unsigned.ipa Payload
