package atrust

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"uneasyconnect/internal/atrustref/internal/ping"
	"uneasyconnect/internal/atrustref/log"
)

const pingNum = 3

type NodeGroup struct {
	WAN []string
	LAN []string
}

type nodeGroupsProbeFunc func(map[string][]string) map[string]string

func (c *Client) getBestNodes(ctx context.Context) (map[string]string, error) {
	failures := make(map[string]error)
	best := selectBestNodes(c.NodeGroups, func(groups map[string][]string) map[string]string {
		return c.getBestReachableNodes(ctx, groups, failures)
	})
	// Allow a trusted alternative in the same group, including a LAN fallback.
	for group, err := range failures {
		if best[group] == "" {
			return nil, err
		}
	}
	return best, nil
}

func selectBestNodes(nodeGroups map[string]NodeGroup, probe nodeGroupsProbeFunc) map[string]string {
	wanNodeGroups := make(map[string][]string, len(nodeGroups))
	for group, nodes := range nodeGroups {
		wanNodeGroups[group] = nodes.WAN
	}
	bestNodes := probe(wanNodeGroups)

	fallbackNodeGroups := make(map[string][]string)
	for group, nodes := range nodeGroups {
		if bestNodes[group] == "" && len(nodes.LAN) > 0 {
			fallbackNodeGroups[group] = nodes.LAN
		}
	}

	if len(fallbackNodeGroups) == 0 {
		return bestNodes
	}
	for group, node := range probe(fallbackNodeGroups) {
		bestNodes[group] = node
	}
	return bestNodes
}

func (c *Client) getBestReachableNodes(ctx context.Context, nodeGroups map[string][]string, failures map[string]error) map[string]string {
	bestNodes := make(map[string]string)
	for group, nodes := range nodeGroups {
		if len(nodes) > 0 {
			var pingList []*ping.TCPing
			var addresses []string
			var chList []<-chan struct{}

			for _, node := range nodes {
				parts := strings.Split(node, ":")
				if len(parts) != 2 {
					continue
				}
				host := parts[0]
				port, err := strconv.Atoi(parts[1])
				if err != nil {
					continue
				}

				tcping := ping.NewTCPing()
				tcping.SetDialContext(c.underlayDialer.DialContext)
				tcping.SetKeyLogWriter(c.tlsKeyLogWriter)
				if c.TLSConfig != nil {
					tcping.VerifyConnection = c.TLSConfig.VerifyConnection
				}
				target := ping.Target{
					Protocol: ping.TCP,
					Host:     host,
					Port:     port,
					Counter:  pingNum,
					Interval: time.Duration(0.5 * float64(time.Second)),
					Timeout:  time.Duration(1 * float64(time.Second)),
				}
				tcping.SetTarget(&target)

				addresses = append(addresses, node)
				pingList = append(pingList, tcping)
				ch := tcping.StartWithContext(ctx)
				chList = append(chList, ch)
			}

			for _, ch := range chList {
				<-ch
			}

			bestScore := time.Duration(0)
			bestNode := ""
			for i, tcping := range pingList {
				if tcping.VerificationError != nil {
					failures[group] = fmt.Errorf("aTrust node %s: %w", addresses[i], tcping.VerificationError)
					continue
				}
				result := tcping.Result()
				score, reachable := nodeProbeScore(result)
				if reachable && (bestScore == 0 || score < bestScore) {
					bestNode = addresses[i]
					bestScore = score
				}
			}

			if bestNode != "" {
				bestNodes[group] = bestNode
				log.Printf("Best node in group %s: %s with quality score %d ms", group, bestNode, bestScore.Milliseconds())
			}
		}
	}

	return bestNodes
}

func nodeProbeScore(result *ping.Result) (time.Duration, bool) {
	if result == nil || result.SuccessCounter == 0 {
		return 0, false
	}
	penalty := time.Second
	if result.Target != nil && result.Target.Timeout > 0 {
		penalty = result.Target.Timeout
	}
	return result.Avg() + time.Duration(result.Failed())*penalty, true
}

func (c *Client) updateBestNodes(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		bestNodes, err := c.getBestNodes(ctx)
		if err != nil {
			log.Printf("aTrust node verification failed: %v", err)
			continue
		}
		c.BestNodesRWMutex.Lock()
		c.BestNodes = bestNodes
		c.BestNodesRWMutex.Unlock()

		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.evictStaleConns(bestNodes, c.MajorNodeGroup)
		}
	}
}
