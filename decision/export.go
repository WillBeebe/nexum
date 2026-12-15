package decision

// Nodes returns a detached snapshot with dependencies before their children.
// Equal node sets serialize identically regardless of merge order.
func (g *Graph) Nodes() []Node {
	nodes, _ := g.Missing(nil)
	return nodes
}

// Closure returns exactly the roots and their transitive dependencies. A
// missing root is an error. Author chains can cross scope boundaries.
func (g *Graph) Closure(roots []string) ([]Node, error) {
	return g.export(roots, false)
}

// Missing exports nodes outside the ancestry of the peer's known IDs.
// Unknown well-formed IDs exclude nothing. A peer can advertise only its
// author heads when it already has all their dependencies.
func (g *Graph) Missing(known []string) ([]Node, error) {
	return g.export(known, true)
}

func (g *Graph) export(roots []string, complement bool) ([]Node, error) {
	if len(roots) > MaxNodes {
		return nil, ErrLimit
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	reached := map[string]bool{}
	todo := make([]string, 0, len(roots))
	for _, id := range roots {
		if !digest(id) {
			return nil, ErrInvalid
		}
		if _, ok := g.nodes[id]; !ok {
			if complement {
				continue
			}
			return nil, ErrMissing
		}
		todo = append(todo, id)
	}
	for len(todo) > 0 {
		id := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if !reached[id] {
			reached[id] = true
			todo = append(todo, g.nodes[id].Record.dependencies()...)
		}
	}
	// Merge admitted only closed DAGs. Filtering a topological order
	// preserves the order among all remaining dependencies.
	order, err := ordered(g.nodes, nil)
	if err != nil {
		return nil, err
	}
	result := make([]Node, 0)
	for _, id := range order {
		if reached[id] != complement {
			result = append(result, g.nodes[id].clone())
		}
	}
	return result, nil
}
