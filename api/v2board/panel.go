package panel

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/sirupsen/logrus"
	"github.com/wyx2685/v2node/conf"
)

// Client communicates with the V2Board / LotusBoard panel API.
type Client struct {
	client                *resty.Client
	APIHost               string
	Token                 string
	NodeId                int
	nodeEtag              string
	userEtag              string
	responseBodyHash      string
	AliveMap              *AliveMap
	LocalRoutesPath       string
	localRoutesModTime    time.Time
	localRoutesModTimeSet bool
}

func New(c *conf.NodeConfig) (*Client, error) {
	client := resty.New()
	if baseTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := baseTransport.Clone()
		tr.ForceAttemptHTTP2 = true
		tr.MaxIdleConns = 64
		tr.MaxIdleConnsPerHost = 16
		tr.IdleConnTimeout = 90 * time.Second
		client.SetTransport(tr)
	}
	retryCount := conf.DefaultNodeRetryCount
	if c.RetryCount != nil {
		retryCount = *c.RetryCount
	}
	client.SetRetryCount(retryCount)
	client.SetRetryWaitTime(500 * time.Millisecond)
	client.SetRetryMaxWaitTime(3 * time.Second)
	client.AddRetryCondition(func(r *resty.Response, err error) bool {
		if err != nil {
			return true
		}
		if r == nil {
			return false
		}
		code := r.StatusCode()
		return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
	})
	client.SetHeader("User-Agent", fmt.Sprintf("v2node go-resty/%s (https://github.com/go-resty/resty)", resty.Version))
	if c.Timeout > 0 {
		client.SetTimeout(time.Duration(c.Timeout) * time.Second)
	} else {
		client.SetTimeout(time.Duration(conf.DefaultNodeTimeout) * time.Second)
	}
	client.OnError(func(req *resty.Request, err error) {
		var v *resty.ResponseError
		if errors.As(err, &v) {
			logrus.Error(v.Err)
		}
	})
	client.SetBaseURL(c.APIHost)
	client.SetQueryParams(map[string]string{
		"node_type": "v2node",
		"node_id":   strconv.Itoa(c.NodeID),
		"token":     c.Key,
	})
	return &Client{
		client:          client,
		Token:           c.Key,
		APIHost:         c.APIHost,
		NodeId:          c.NodeID,
		AliveMap:        &AliveMap{},
		LocalRoutesPath: c.LocalRoutesPath,
	}, nil
}
