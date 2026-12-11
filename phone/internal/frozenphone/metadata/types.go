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

// Package metadata owns the retained v9.0.40 data and read-only lookup state.
// Its protobuf value types are shared, but its data and state are not upstream's.
package metadata

import upstream "github.com/nyaruka/phonenumbers/v2/metadata"

type (
	PhoneMetadata           = upstream.PhoneMetadata
	PhoneMetadataCollection = upstream.PhoneMetadataCollection
	PhoneNumberDesc         = upstream.PhoneNumberDesc
	NumberFormat            = upstream.NumberFormat
)
