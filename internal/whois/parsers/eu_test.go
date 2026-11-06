package parsers

import (
	"errors"
	"testing"

	"github.com/glimps-re/rdap-lookup/internal/whois"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

func TestEUParser_Name(t *testing.T) {
	p := NewEUParser()
	if p.Name() != "eu" {
		t.Errorf("Name() = %q, want eu", p.Name())
	}
}

func TestEUParser_SupportsTLD(t *testing.T) {
	p := NewEUParser()

	tests := []struct {
		tld      string
		expected bool
	}{
		{"eu", true},
		{"EU", true},
		{"Eu", true},
		{"com", false},
		{"de", false},
	}

	for _, tt := range tests {
		t.Run(tt.tld, func(t *testing.T) {
			if got := p.SupportsTLD(tt.tld); got != tt.expected {
				t.Errorf("SupportsTLD(%q) = %v, want %v", tt.tld, got, tt.expected)
			}
		})
	}
}

func TestEUParser_Parse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		response string
		domain   string
		want     *whois.ParseResult
		wantErr  error
	}{
		{
			name: "basic domain",
			response: `Domain: example.eu
Script: LATIN

Registrant:
        NOT DISCLOSED!
        Visit www.eurid.eu for webbased whois.

Technical:
        Name: Technical Contact
        Organisation: Example Tech Ltd
        Language: en
        Phone: +32.123456789
        Email: tech@example.eu

Registrar:
        Name: Example Registrar
        Website: https://www.example-registrar.eu

Name servers:
        ns1.example.eu
        ns2.example.eu

DNSSEC:
        signedDelegation

Please visit www.eurid.eu for more info.
`,
			domain: "example.eu",
			want: &whois.ParseResult{
				Domain: &whois.ParsedDomain{
					DomainName:  "example.eu",
					Nameservers: []string{"ns1.example.eu", "ns2.example.eu"},
					Registrar: &whois.ParsedEntity{
						Name:    "Example Registrar",
						Address: "https://www.example-registrar.eu",
					},
					TechContact: &whois.ParsedEntity{
						Name:         "Technical Contact",
						Organization: "Example Tech Ltd",
						Email:        "tech@example.eu",
						Phone:        "+32.123456789",
					},
					DNSSECSigned: ptr(true),
				},
				Confidence: whois.ConfidenceHigh,
				ParserName: "eu",
			},
		},
		{
			name:     "not found: Status available",
			response: "Status: AVAILABLE\n",
			domain:   "notfound.eu",
			want: &whois.ParseResult{
				Domain: &whois.ParsedDomain{
					DomainName: "notfound.eu",
					Status:     []string{"AVAILABLE"},
				},
				Confidence: whois.ConfidenceLow,
				ParserName: "eu",
				Errors:     []string{"domain not found or available"},
				NotFound:   true,
			},
			wantErr: whois.ErrDomainNotFound,
		},
		{
			name:     "not found: Not found",
			response: "Domain not found\n",
			domain:   "notfound.eu",
			want: &whois.ParseResult{
				Domain:     &whois.ParsedDomain{DomainName: "notfound.eu"},
				Confidence: whois.ConfidenceLow,
				ParserName: "eu",
				Errors:     []string{"domain not found or available"},
				NotFound:   true,
			},
			wantErr: whois.ErrDomainNotFound,
		},
		{
			name:     "not found: No entries",
			response: "No entries found\n",
			domain:   "notfound.eu",
			want: &whois.ParseResult{
				Domain:     &whois.ParsedDomain{DomainName: "notfound.eu"},
				Confidence: whois.ConfidenceLow,
				ParserName: "eu",
				Errors:     []string{"domain not found or available"},
				NotFound:   true,
			},
			wantErr: whois.ErrDomainNotFound,
		},
		{
			name: "not found: real eu registry answer",
			response: `% The WHOIS service offered by EURid and the access to the records
% in the EURid WHOIS database are provided for information purposes
% only. It allows persons to check whether a specific domain name
% is still available or not and to obtain information related to
% the registration records of existing domain names.
%
% EURid cannot, under any circumstances, be held liable in case the
% stored information would prove to be wrong, incomplete or not
% accurate in any sense.
%
% By submitting a query, you agree not to use the information made
% available to:
%
% - allow, enable or otherwise support the transmission of unsolicited,
%   commercial advertising or other solicitations whether via email or
%   otherwise;
% - target advertising in any possible way;
% - cause nuisance in any possible way by sending messages to registrants,
%   whether by automated, electronic processes capable of enabling
%   high volumes or by other possible means.
%
% Without prejudice to the above, it is explicitly forbidden to extract,
% copy and/or use or re-utilise in any form and by any means
% (electronically or not) the whole or a quantitatively or qualitatively
% substantial part of the contents of the WHOIS database without prior
% and explicit permission by EURid, nor in any attempt hereof, to apply
% automated, electronic processes to EURid (or its systems).
%
% You agree that any reproduction and/or transmission of data for
% commercial purposes will always be considered as the extraction of a
% substantial part of the content of the WHOIS database.
%
% By submitting the query, you agree to abide by this policy and accept
% that EURid can take measures to limit the use of its WHOIS services
% to protect the privacy of its registrants or the integrity
% of the database.
%
% The EURid WHOIS service on port 43 (textual WHOIS) never discloses
% any information concerning the registrant.
% Registrant and on-site contact information can be obtained through use of the
% web-based WHOIS service available from the EURid website www.eurid.eu
%
% WHOIS notfound.eu
Domain: notfound.eu
Script: LATIN
Status: AVAILABLE
`,
			domain: "notfound.eu",
			want: &whois.ParseResult{
				Domain: &whois.ParsedDomain{
					DomainName: "notfound.eu",
					Status:     []string{"AVAILABLE"},
				},
				Confidence: whois.ConfidenceLow,
				ParserName: "eu",
				Errors:     []string{"domain not found or available"},
				NotFound:   true,
			},
			wantErr: whois.ErrDomainNotFound,
		},
		{
			name:     "not found: phrase inside a line is not trusted",
			response: "Access denied: client IP not found in allowlist\n",
			domain:   "notfound.eu",
			want: &whois.ParseResult{
				Domain:     &whois.ParsedDomain{DomainName: "notfound.eu"},
				Confidence: whois.ConfidenceHigh,
				ParserName: "eu",
			},
			wantErr: whois.ErrNoRegistrationData,
		},
		{
			name:   "empty response",
			domain: "example.eu",
			want: &whois.ParseResult{
				Domain:     &whois.ParsedDomain{DomainName: "example.eu"},
				Confidence: whois.ConfidenceHigh,
				ParserName: "eu",
			},
			wantErr: whois.ErrNoRegistrationData,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := NewEUParser()

			got, err := p.Parse(tc.response, tc.domain)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if diff := cmp.Diff(tc.want, got, cmpopts.IgnoreFields(whois.ParsedDomain{}, "RawResponse")); diff != "" {
				t.Errorf("Parse() mismatch (-want +got):\n%s", diff)
			}
			if err := got.Err(); !errors.Is(err, tc.wantErr) {
				t.Errorf("Err() = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestParseEUDate(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantYear int
		wantNil  bool
	}{
		{"RFC3339", "2024-01-15T10:30:00Z", 2024, false},
		{"Date only", "2024-01-15", 2024, false},
		{"European format", "15.01.2024", 2024, false},
		{"Empty string", "", 0, true},
		{"Invalid", "not a date", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseEUDate(tt.input)
			if tt.wantNil {
				if result != nil {
					t.Errorf("parseEUDate(%q) = %v, want nil", tt.input, result)
				}
			} else {
				if result == nil {
					t.Errorf("parseEUDate(%q) = nil, want year %d", tt.input, tt.wantYear)
				} else if result.Year() != tt.wantYear {
					t.Errorf("parseEUDate(%q).Year() = %d, want %d", tt.input, result.Year(), tt.wantYear)
				}
			}
		})
	}
}

func TestNormalizeEUNameserver(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"ns1.example.eu", "ns1.example.eu"},
		{"NS1.EXAMPLE.EU", "ns1.example.eu"},
		{"ns1.example.eu.", "ns1.example.eu"},
		{"keyTag:12345 flags:257", ""}, // DNSSEC key, not nameserver
		{"example", ""},                // No dot
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := normalizeEUNameserver(tt.input)
			if result != tt.expected {
				t.Errorf("normalizeEUNameserver(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func BenchmarkEUParser_Parse(b *testing.B) {
	p := NewEUParser()

	response := `Domain: example.eu
Script: LATIN
Technical:
        Name: Technical Contact
        Organisation: Example Tech Ltd
Registrar:
        Name: Example Registrar
Name servers:
        ns1.example.eu
        ns2.example.eu
DNSSEC:
        signedDelegation
`

	b.ResetTimer()
	for b.Loop() {
		_, _ = p.Parse(response, "example.eu")
	}
}
