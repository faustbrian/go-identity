// Copyright (C) 2009 The Libphonenumber Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package frozenphone

import (
	"github.com/faustbrian/go-identity/phone/internal/frozenphone/metadata"
	upstream "github.com/nyaruka/phonenumbers/v2"
)

// These value schemas are byte-identical in v2.0.14 and v2.1.0. Aliasing their
// public definitions avoids registering duplicate protobuf file descriptors.
// No upstream parser, formatter or metadata lookup is called here.
type (
	PhoneNumber                   = upstream.PhoneNumber
	PhoneNumber_CountryCodeSource = upstream.PhoneNumber_CountryCodeSource
	PhoneMetadata                 = metadata.PhoneMetadata
	PhoneMetadataCollection       = metadata.PhoneMetadataCollection
	PhoneNumberDesc               = metadata.PhoneNumberDesc
	NumberFormat                  = metadata.NumberFormat
)

const (
	PhoneNumber_UNSPECIFIED                   = upstream.PhoneNumber_UNSPECIFIED
	PhoneNumber_FROM_NUMBER_WITH_PLUS_SIGN    = upstream.PhoneNumber_FROM_NUMBER_WITH_PLUS_SIGN
	PhoneNumber_FROM_NUMBER_WITH_IDD          = upstream.PhoneNumber_FROM_NUMBER_WITH_IDD
	PhoneNumber_FROM_NUMBER_WITHOUT_PLUS_SIGN = upstream.PhoneNumber_FROM_NUMBER_WITHOUT_PLUS_SIGN
	PhoneNumber_FROM_DEFAULT_COUNTRY          = upstream.PhoneNumber_FROM_DEFAULT_COUNTRY
)
