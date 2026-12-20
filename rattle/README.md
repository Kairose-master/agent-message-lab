# Four-state Rattle sketch

[sender.rt](sender.rt) specializes the visible-sender criterion to equality of two fair bits. A host supplies a complete truth table, one Boolean per world. No single realized route is sufficient. Each left row and right column needs both states or neither. That forces the four choices to agree. Hidden senders admit 8 of the 16 rules. Visible senders admit only 2.

The syntax follows the [Rattle guide](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/GUIDE.md). This is a source sketch. It has not been compiled or verified. The separate Node test enumerates the proposed Boolean predicate. It does not invoke Rattle or establish a compiler result. No runtime or external effects are modeled here.
