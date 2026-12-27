package banger.mcp.vt;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import banger.mcp.server.ToolException;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.BuiltInDataType;
import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.UnionDataType;
import ghidra.program.model.listing.Program;

/**
 * Copies data types from one program to another and recomputes their layout for the
 * destination's data organization (pointer size, alignment). Ghidra's own copy keeps byte
 * offsets, which is right between builds of one architecture and wrong between x86-64 and
 * x86: a {@code struct { void *p; int n; }} must go from 16 bytes with {@code n} at 8 to 8
 * bytes with {@code n} at 4.
 * <p>
 * Structures and unions are rebuilt from their defined fields in order (padding and undefined
 * filler are dropped and recomputed); pointers become destination-sized pointers to the ported
 * pointee; arrays, typedefs and function definitions are ported recursively; enums are copied.
 * <p>
 * A structure whose fields sit where a {@code #pragma pack(N)} puts them is ported with that
 * packing. A structure with unknown bytes between its fields (a partly recovered class: fields
 * at 0x0, 0x20, 0xb0...) cannot be re-laid out, because nobody knows what the unknown bytes hold
 * on the destination. Only the fields before the first gap are ported, the rest is reported,
 * and the structure is marked partial: its destination size is a lower bound. A container that
 * embeds a partial structure by value stops after that field for the same reason. Packing the
 * known fields together instead would invent offsets that look right in the decompiler and are
 * not. Pointer-sized unknown fields ({@code undefined8} on x86-64) are kept as they are and
 * flagged, since they may be pointers. Must run inside a transaction on the destination.
 * <p>
 * Without {@code overwrite} nothing in the destination is replaced. A destination type of the
 * same kind is kept and used. A different kind of type at the same path (an enum or typedef
 * where a structure is ported) is a collision: the destination type stays, the ported type is
 * added under Ghidra's conflict name ({@code Name.conflict}), and the collision is reported.
 */
public final class TypePorter {

	private final Program src;
	private final Program dst;
	private final DataTypeManager dtm;
	private final boolean overwrite;
	private final int srcPtr;
	private final int dstPtr;

	/** Source type -> destination type, for everything ported or kept. */
	private final Map<DataType, DataType> ported = new IdentityHashMap<>();
	/** Destination composites created (or cleared) by this run that still need fields. */
	private final Map<DataType, Composite> shells = new IdentityHashMap<>();
	private final Set<DataType> filled = new HashSet<>();
	/** Source composites ported without all their fields or bytes: destination size is a lower bound. */
	private final Set<DataType> partial = Collections.newSetFromMap(new IdentityHashMap<>());
	private final List<Map<String, Object>> report = new ArrayList<>();
	private final List<String> kept = new ArrayList<>();
	private final List<Map<String, Object>> collisions = new ArrayList<>();

	public TypePorter(Program src, Program dst, boolean overwrite) {
		this.src = src;
		this.dst = dst;
		this.dtm = dst.getDataTypeManager();
		this.overwrite = overwrite;
		this.srcPtr = src.getDataTypeManager().getDataOrganization().getPointerSize();
		this.dstPtr = dtm.getDataOrganization().getPointerSize();
	}

	/** Finds source types by full path ("/cat/Name") or by name (must be unique). */
	public List<DataType> find(List<String> names) {
		DataTypeManager sdtm = src.getDataTypeManager();
		List<DataType> out = new ArrayList<>();
		for (String n : names) {
			if (n.startsWith("/")) {
				DataType t = sdtm.getDataType(n);
				if (t == null) {
					throw new ToolException("No type " + n + " in " + src.getName() + ".");
				}
				out.add(t);
				continue;
			}
			List<DataType> found = new ArrayList<>();
			sdtm.findDataTypes(n, found);
			found.removeIf(t -> t instanceof BuiltInDataType);
			if (found.isEmpty()) {
				throw new ToolException(
					"No type named " + n + " in " + src.getName() +
						"; give its exact name or its path ('/category/Name').");
			}
			if (found.size() > 1) {
				throw new ToolException("Type name " + n + " is ambiguous; use a path: " +
					found.stream().map(DataType::getPathName).toList());
			}
			out.add(found.get(0));
		}
		return out;
	}

	/** Every structure, union, typedef and enum in a source category, optionally recursive. */
	public List<DataType> inCategory(String path, boolean recursive) {
		Category c = src.getDataTypeManager().getCategory(new CategoryPath(path));
		if (c == null) {
			throw new ToolException("No category " + path + " in " + src.getName() + ".");
		}
		List<DataType> out = new ArrayList<>();
		collect(c, recursive, out);
		return out;
	}

	private static void collect(Category c, boolean recursive, List<DataType> out) {
		for (DataType t : c.getDataTypes()) {
			if (t instanceof Composite || t instanceof TypeDef || t instanceof Enum) {
				out.add(t);
			}
		}
		if (recursive) {
			for (Category sub : c.getCategories()) {
				collect(sub, true, out);
			}
		}
	}

	public Map<String, Object> port(List<DataType> roots) {
		List<String> top = new ArrayList<>();
		for (DataType t : roots) {
			top.add(map(t).getPathName());
		}
		// Fields last: embedded composites first, so sizes are known when a container is laid out.
		fillAll();
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("source_pointer_size", srcPtr);
		out.put("destination_pointer_size", dstPtr);
		out.put("ported", top);
		out.put("composites", report);
		out.put("kept_existing", kept);
		out.put("collisions", collisions);
		out.put("types_touched", ported.size());
		return out;
	}

	/** Ports one type (and what it uses) and returns the destination type. */
	public DataType portType(DataType t) {
		DataType out = map(t);
		fillAll();
		return out;
	}

	/** Composites laid out so far: their sizes, moved fields and flags. */
	public List<Map<String, Object>> composites() {
		return report;
	}

	/** Destination types of another kind that were in the way, and were kept. */
	public List<Map<String, Object>> collisions() {
		return collisions;
	}

	private void fillAll() {
		// Filling can reach new types (pointees), so repeat until nothing is left.
		boolean more = true;
		while (more) {
			more = false;
			for (DataType s : new ArrayList<>(shells.keySet())) {
				if (!filled.contains(s)) {
					fill(s);
					more = true;
				}
			}
		}
	}

	/** The destination counterpart of a source type, creating shells for composites. */
	private DataType map(DataType t) {
		DataType done = ported.get(t);
		if (done != null) {
			return done;
		}
		DataType out;
		if (t instanceof Pointer p) {
			DataType target = p.getDataType();
			int len =
				p.hasLanguageDependantLength() || p.getLength() == srcPtr ? -1 : p.getLength();
			out = new PointerDataType(target == null ? null : map(target), len, dtm);
		}
		else if (t instanceof Array a) {
			DataType e = map(a.getDataType());
			out = new ArrayDataType(e, a.getNumElements(),
				e.getLength() > 0 ? e.getLength() : a.getElementLength(), dtm);
		}
		else if (t instanceof BitFieldDataType b) {
			out = b; // handled by fill
		}
		else if (t instanceof BuiltInDataType) {
			out = t.clone(dtm); // sizes follow the destination (long, pointer-sized ints)
		}
		else if (t instanceof Composite c) {
			out = shell(c);
		}
		else {
			DataType existing = existing(t);
			boolean sameKind = existing != null && kind(existing).equals(kind(t));
			// Replace only what overwrite authorizes; a collision is added under a new name.
			boolean collides = existing != null && !sameKind && !overwrite;
			DataTypeConflictHandler handler = collides ? DataTypeConflictHandler.DEFAULT_HANDLER
					: DataTypeConflictHandler.REPLACE_HANDLER;
			if (sameKind && !overwrite) {
				kept.add(existing.getPathName());
				out = existing;
			}
			else if (t instanceof TypeDef td) {
				DataType base = map(td.getDataType());
				out =
					dtm.resolve(new TypedefDataType(td.getCategoryPath(), td.getName(), base, dtm),
						handler);
			}
			else if (t instanceof FunctionDefinition fd) {
				FunctionDefinitionDataType f =
					new FunctionDefinitionDataType(fd.getCategoryPath(), fd.getName(), dtm);
				f.setReturnType(map(fd.getReturnType()));
				List<ParameterDefinition> params = new ArrayList<>();
				for (ParameterDefinition pd : fd.getArguments()) {
					params.add(new ParameterDefinitionImpl(pd.getName(), map(pd.getDataType()),
						pd.getComment()));
				}
				f.setArguments(params.toArray(ParameterDefinition[]::new));
				f.setVarArgs(fd.hasVarArgs());
				f.setNoReturn(fd.hasNoReturn());
				// The calling convention is not ported: it is architecture specific.
				out = dtm.resolve(f, handler);
			}
			else {
				// resolve() also adds what t uses: replace those only with overwrite, too.
				out = dtm.resolve(t, overwrite ? DataTypeConflictHandler.REPLACE_HANDLER
						: DataTypeConflictHandler.DEFAULT_HANDLER);
			}
			if (collides) {
				collision(t, existing, out);
			}
		}
		ported.put(t, out);
		return out;
	}

	/**
	 * The destination's version of a type: whatever is at the same path (which may be another
	 * kind of type: a collision), or else the only type of that name and kind in any category
	 * (debug info puts types under a per-file category such as "/game_x86.pdb").
	 */
	private DataType existing(DataType t) {
		DataType same = dtm.getDataType(t.getCategoryPath(), t.getName());
		if (same != null) {
			return same;
		}
		List<DataType> named = new ArrayList<>();
		dtm.findDataTypes(t.getName(), named);
		named.removeIf(d -> d instanceof BuiltInDataType || !kind(d).equals(kind(t)));
		return named.size() == 1 ? named.get(0) : null;
	}

	/** An empty destination composite to fill later (or the existing one, kept). */
	private DataType shell(Composite c) {
		DataType existing = existing(c);
		boolean sameKind = existing != null && kind(existing).equals(kind(c));
		if (sameKind && !overwrite && !((Composite) existing).isNotYetDefined()) {
			kept.add(existing.getPathName());
			ported.put(c, existing);
			return existing;
		}
		Composite target;
		if (sameKind) {
			// With overwrite, or a placeholder that was never defined: fill it in place.
			target = (Composite) existing;
			if (target instanceof Structure s) {
				s.deleteAll();
			}
			else {
				for (int i = target.getNumComponents() - 1; i >= 0; i--) {
					target.delete(i);
				}
			}
		}
		else {
			Composite fresh = c instanceof Union
					? new UnionDataType(c.getCategoryPath(), c.getName(), dtm)
					: new StructureDataType(c.getCategoryPath(), c.getName(), 0, dtm);
			// Something else at this path (an enum, a typedef, the other composite kind) is
			// replaced only with overwrite; otherwise the port is added as Name.conflict.
			boolean collides = existing != null && !overwrite;
			target = (Composite) dtm.resolve(fresh,
				collides ? DataTypeConflictHandler.DEFAULT_HANDLER
						: DataTypeConflictHandler.REPLACE_HANDLER);
			if (collides) {
				collision(c, existing, target);
			}
		}
		ported.put(c, target);
		shells.put(c, target);
		return target;
	}

	/** Records that {@code existing} was in the way and kept; the port went to {@code as}. */
	private void collision(DataType source, DataType existing, DataType as) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("path", existing.getPathName());
		m.put("destination_kind", kind(existing));
		m.put("source_kind", kind(source));
		m.put("ported_as", as.getPathName());
		m.put("note", "The destination's " + kind(existing) + " was kept. Pass overwrite to " +
			"replace it with the " + kind(source) + ".");
		collisions.add(m);
	}

	/** What kind of type this is, for deciding whether a destination type is its counterpart. */
	static String kind(DataType t) {
		if (t instanceof Union) {
			return "union";
		}
		if (t instanceof Structure) {
			return "struct";
		}
		if (t instanceof TypeDef) {
			return "typedef";
		}
		if (t instanceof Enum) {
			return "enum";
		}
		if (t instanceof FunctionDefinition) {
			return "function definition";
		}
		if (t instanceof Pointer) {
			return "pointer";
		}
		if (t instanceof Array) {
			return "array";
		}
		return t.getClass().getSimpleName();
	}

	private void fill(DataType source) {
		Composite target = shells.get(source);
		if (target == null || !filled.add(source)) {
			return;
		}
		Composite c = (Composite) source;
		// Embedded (by-value) composites first.
		for (DataTypeComponent comp : c.getDefinedComponents()) {
			DataType inner = byValue(comp.getDataType());
			if (inner != null) {
				map(inner);
				fill(inner);
			}
		}
		List<DataTypeComponent> fields = new ArrayList<>();
		for (DataTypeComponent comp : c.getDefinedComponents()) {
			if (!(comp.getDataType() instanceof Undefined && comp.getFieldName() == null)) {
				fields.add(comp); // undefined filler is dropped and recomputed
			}
		}
		Layout lay =
			c.isPackingEnabled() ? new Layout(fields.size(), 0, false) : layoutOf(c, fields);
		List<String> flags = new ArrayList<>();
		target.setDescription(c.getDescription());
		target.setPackingEnabled(true);
		if (lay.pack() > 0) {
			target.setExplicitPackingValue(lay.pack());
			flags.add("ported with pack(" + lay.pack() + "), which reproduces the source offsets");
		}
		int done = 0;
		String stop = null; // why the fields after `done` were not ported
		String lowerBound = null; // why the size is a lower bound although every field is here
		for (DataTypeComponent comp : fields.subList(0, lay.keep())) {
			DataType t = comp.getDataType();
			if (t instanceof Undefined && t.getLength() == srcPtr && srcPtr != dstPtr) {
				flags.add(name(comp) + " is a pointer-sized unknown (" + t.getName() +
					"); it may be a pointer");
			}
			try {
				if (comp.isBitFieldComponent() && t instanceof BitFieldDataType b) {
					target.addBitField(map(b.getBaseDataType()), b.getDeclaredBitSize(),
						comp.getFieldName(), comp.getComment());
				}
				else {
					DataType m = map(t);
					target.add(m, m.getLength() > 0 ? m.getLength() : comp.getLength(),
						comp.getFieldName(), comp.getComment());
				}
			}
			catch (Exception e) {
				flags.add(name(comp) + " could not be ported: " + e.getMessage());
			}
			done++;
			DataType inner = byValue(t);
			if (inner != null && partial.contains(inner)) {
				String why =
					name(comp) + " embeds " + inner.getName() + ", which was ported partially";
				if (c instanceof Structure && done < fields.size()) {
					stop = why + ", so the offsets after it are unknown";
					break;
				}
				lowerBound = why; // the last field, or a union member
			}
		}
		if (stop == null && lay.keep() < fields.size()) {
			DataTypeComponent gap = fields.get(lay.keep());
			stop = name(gap) + " is at " + hex(gap.getOffset()) +
				" on the source, after bytes nobody has defined, so its offset here is unknown";
		}
		if (stop == null && lowerBound == null && lay.tail()) {
			lowerBound = "the source has undefined bytes after its last field (" +
				hex(c.getLength()) + " bytes in all)";
		}
		if (stop != null) {
			flags.add("only the first " + done + " of " + fields.size() + " fields were ported: " +
				stop + ". Define the rest from the destination's own evidence.");
		}
		else if (lowerBound != null) {
			flags.add(lowerBound + "; the size here is a lower bound");
		}
		if (stop != null || lowerBound != null) {
			partial.add(source);
		}
		if (!c.isPackingEnabled()) {
			target.setPackingEnabled(false); // freeze the computed offsets, like the source
		}
		Map<String, Object> m = layout(c, target, flags);
		if (partial.contains(source)) {
			m.put("partial", true);
			m.put("fields_not_ported", fields.size() - done);
		}
		report.add(m);
	}

	/**
	 * How many leading fields of a non-packed source structure can be re-laid out, and with
	 * which packing (0: natural). {@code tail}: undefined bytes follow the last field.
	 */
	private record Layout(int keep, int pack, boolean tail) {}

	private Layout layoutOf(Composite c, List<DataTypeComponent> fields) {
		if (c instanceof Union || fields.isEmpty() ||
			fields.stream().anyMatch(DataTypeComponent::isBitFieldComponent)) {
			// Members of a union all start at 0; bit-field packing rules vary: do not second-guess.
			return new Layout(fields.size(), 0, false);
		}
		int[] natural = fit(fields, 0);
		if (natural[0] == fields.size()) {
			return new Layout(fields.size(), 0, c.getLength() > natural[1]);
		}
		for (int pack : new int[] { 1, 2, 4, 8 }) {
			int[] packed = fit(fields, pack);
			if (packed[0] == fields.size()) {
				return new Layout(fields.size(), pack, c.getLength() > packed[1]);
			}
		}
		return new Layout(natural[0], 0, false);
	}

	/**
	 * Lays the fields out with natural alignment (capped at {@code pack} when non-zero) and
	 * returns {how many leading fields land on their source offsets, the aligned size if all do}.
	 */
	private int[] fit(List<DataTypeComponent> fields, int pack) {
		int end = 0;
		int maxAlign = 1;
		for (int i = 0; i < fields.size(); i++) {
			DataTypeComponent comp = fields.get(i);
			int align = alignOf(comp.getDataType());
			if (pack > 0) {
				align = Math.min(align, pack);
			}
			maxAlign = Math.max(maxAlign, align);
			int at = roundUp(end, align);
			if (at != comp.getOffset()) {
				return new int[] { i, -1 };
			}
			end = at + comp.getLength();
		}
		return new int[] { fields.size(), roundUp(end, maxAlign) };
	}

	/**
	 * A type's natural alignment on the source. Ghidra gives a non-packed composite (as PDB
	 * types are) an alignment of 1, so a composite's alignment is computed from its fields.
	 */
	private int alignOf(DataType t) {
		while (true) {
			if (t instanceof TypeDef td) {
				t = td.getBaseDataType();
			}
			else if (t instanceof Array a) {
				t = a.getDataType();
			}
			else {
				break;
			}
		}
		if (t instanceof Composite c && !c.isPackingEnabled()) {
			int m = 1;
			for (DataTypeComponent comp : c.getDefinedComponents()) {
				if (!(comp.getDataType() instanceof Undefined && comp.getFieldName() == null)) {
					m = Math.max(m, alignOf(comp.getDataType()));
				}
			}
			return m;
		}
		return t instanceof Composite c ? c.getAlignment()
				: src.getDataTypeManager().getDataOrganization().getAlignment(t);
	}

	private static int roundUp(int v, int align) {
		return align <= 1 ? v : (v + align - 1) / align * align;
	}

	/** The composite a field embeds by value (through arrays and typedefs), if any. */
	private static DataType byValue(DataType t) {
		while (true) {
			if (t instanceof Array a) {
				t = a.getDataType();
			}
			else if (t instanceof TypeDef td) {
				t = td.getBaseDataType();
			}
			else {
				return t instanceof Composite ? t : null;
			}
		}
	}

	private static Map<String, Object> layout(Composite s, Composite d, List<String> flags) {
		Map<String, Object> m = new LinkedHashMap<>();
		m.put("type", d.getPathName());
		m.put("kind", d instanceof Union ? "union" : "struct");
		m.put("size", s.getLength() + " -> " + d.getLength());
		List<String> moved = new ArrayList<>();
		Map<String, Integer> srcOffsets = new LinkedHashMap<>();
		for (DataTypeComponent comp : s.getDefinedComponents()) {
			if (comp.getFieldName() != null) {
				srcOffsets.put(comp.getFieldName(), comp.getOffset());
			}
		}
		for (DataTypeComponent comp : d.getDefinedComponents()) {
			Integer was = comp.getFieldName() == null ? null : srcOffsets.get(comp.getFieldName());
			if (was != null && was != comp.getOffset()) {
				moved.add(comp.getFieldName() + " " + hex(was) + " -> " + hex(comp.getOffset()));
			}
		}
		m.put("fields_moved", moved);
		if (!flags.isEmpty()) {
			m.put("check", flags);
		}
		return m;
	}

	private static String name(DataTypeComponent c) {
		return c.getFieldName() != null ? c.getFieldName() : "field at " + hex(c.getOffset());
	}

	private static String hex(int v) {
		return "0x" + Integer.toHexString(v);
	}
}
