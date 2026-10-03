/*
 *   Copyright 2023 Martin Proffitt <mproffitt@choclab.net>
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package transport

import (
	"context"
	"net/http"
	"time"
)

type HttpClient interface {
	Post(ctx context.Context, urlstr string, recv, send any) error
	Get(ctx context.Context, urlstr string, recv any) error
	DoWithBackoff(ctx context.Context, req *http.Request, recv any) error
}

type client struct {
	*http.Client

	// maxElapsed bounds how long DoWithBackoff keeps retrying. Zero or less
	// attempts the request exactly once.
	maxElapsed time.Duration
}

var c client = client{
	Client: &http.Client{
		Timeout: 10 * time.Second,
	},
	maxElapsed: 15 * time.Minute,
}

var DefaultHttpClient HttpClient = &c
