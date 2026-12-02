package panel

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"strings"

	"github.com/vmihailenco/msgpack/v5"
)

type OnlineUser struct {
	UID int
	IP  string
}

type UserInfo struct {
	Id          int    `json:"id" msgpack:"id"`
	Uuid        string `json:"uuid" msgpack:"uuid"`
	SpeedLimit  int    `json:"speed_limit" msgpack:"speed_limit"`
	DeviceLimit int    `json:"device_limit" msgpack:"device_limit"`
}

type UserListBody struct {
	Users []UserInfo `json:"users" msgpack:"users"`
}

type AliveMap struct {
	Alive map[int]int `json:"alive"`
}

// GetUserList pulls the node's authorized users from the panel.
// notModified is true only when the panel returned HTTP 304 Not Modified,
// distinguishing "unchanged" from HTTP 200 with an empty {"users":[]} list.
func (c *Client) GetUserList(ctx context.Context) (users []UserInfo, notModified bool, err error) {
	const path = "/api/v1/server/UniProxy/user"
	r, err := c.client.R().
		SetContext(ctx).
		SetHeader("If-None-Match", c.userEtag).
		SetHeader("X-Response-Format", "msgpack").
		SetDoNotParseResponse(true).
		Get(path)
	if err != nil {
		return nil, false, err
	}
	if r == nil || r.RawResponse == nil {
		return nil, false, fmt.Errorf("received nil response or raw response")
	}
	defer r.RawResponse.Body.Close()

	if r.StatusCode() == http.StatusNotModified {
		return nil, true, nil
	}
	if r.StatusCode() != http.StatusOK {
		return nil, false, fmt.Errorf("get user list error: unexpected status code %d", r.StatusCode())
	}

	userlist := &UserListBody{
		Users: make([]UserInfo, 0),
	}
	if strings.Contains(r.Header().Get("Content-Type"), "application/x-msgpack") {
		decoder := msgpack.NewDecoder(r.RawResponse.Body)
		if err := decoder.Decode(userlist); err != nil {
			return nil, false, fmt.Errorf("decode user list error: %w", err)
		}
		if userlist.Users == nil {
			userlist.Users = make([]UserInfo, 0)
		}
	} else {
		dec := jsontext.NewDecoder(r.RawResponse.Body)
		for {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, false, fmt.Errorf("decode user list error: %w", err)
			}
			if tok.Kind() == '"' && tok.String() == "users" {
				break
			}
		}
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false, fmt.Errorf("decode user list error: %w", err)
		}
		if tok.Kind() != '[' {
			return nil, false, fmt.Errorf(`decode user list error: expected "users" array`)
		}
		for dec.PeekKind() != ']' {
			val, err := dec.ReadValue()
			if err != nil {
				return nil, false, fmt.Errorf("decode user list error: read user object: %w", err)
			}
			var u UserInfo
			if err := json.Unmarshal(val, &u); err != nil {
				return nil, false, fmt.Errorf("decode user list error: unmarshal user error: %w", err)
			}
			userlist.Users = append(userlist.Users, u)
		}
	}
	c.userEtag = r.Header().Get("ETag")
	return userlist.Users, false, nil
}

// ResetUserEtag clears the cached user-list ETag so the next GetUserList poll
// requests a full 200 OK payload (used when applying a fetched user diff fails).
func (c *Client) ResetUserEtag() {
	c.userEtag = ""
}

// GetUserAlive fetches the alive_ip count for users.
func (c *Client) GetUserAlive(ctx context.Context) (map[int]int, error) {
	const path = "/api/v1/server/UniProxy/alivelist"
	r, err := c.client.R().
		SetContext(ctx).
		ForceContentType("application/json").
		Get(path)
	if err != nil {
		return nil, fmt.Errorf("get user alive list error: %w", err)
	}
	if r == nil || r.RawResponse == nil {
		return nil, fmt.Errorf("get user alive list error: received nil response")
	}
	if r.StatusCode() >= http.StatusBadRequest {
		return nil, fmt.Errorf("get user alive list error: unexpected status code %d", r.StatusCode())
	}
	alive := &AliveMap{}
	if err := json.Unmarshal(r.Body(), alive); err != nil {
		return nil, fmt.Errorf("unmarshal user alive list error: %w", err)
	}
	if alive.Alive == nil {
		alive.Alive = make(map[int]int)
	}
	c.AliveMap = alive
	return alive.Alive, nil
}

type UserTraffic struct {
	UID      int
	Upload   int64
	Download int64
}

// ReportUserTraffic reports user traffic to the panel. Any non-2xx HTTP status
// (such as panel 500/502/503/429/401) returns an error so the caller rolls back
// the drained counters instead of losing traffic silently.
func (c *Client) ReportUserTraffic(ctx context.Context, userTraffic []UserTraffic) error {
	data := make(map[int][]int64, len(userTraffic))
	for i := range userTraffic {
		data[userTraffic[i].UID] = []int64{userTraffic[i].Upload, userTraffic[i].Download}
	}
	const path = "/api/v1/server/UniProxy/push"
	r, err := c.client.R().
		SetContext(ctx).
		SetBody(data).
		ForceContentType("application/json").
		Post(path)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("report user traffic error: received nil response")
	}
	if r.StatusCode() >= http.StatusBadRequest {
		return fmt.Errorf("report user traffic error: unexpected status code %d", r.StatusCode())
	}
	return nil
}

func (c *Client) ReportNodeOnlineUsers(ctx context.Context, data *map[int][]string) error {
	const path = "/api/v1/server/UniProxy/alive"
	r, err := c.client.R().
		SetContext(ctx).
		SetBody(data).
		ForceContentType("application/json").
		Post(path)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("report online users error: received nil response")
	}
	if r.StatusCode() >= http.StatusBadRequest {
		return fmt.Errorf("report online users error: unexpected status code %d", r.StatusCode())
	}
	return nil
}
