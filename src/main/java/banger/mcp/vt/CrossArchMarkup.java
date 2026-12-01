package banger.mcp.vt;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.cmd.function.FunctionRenameOption;
import ghidra.feature.vt.api.main.VTAssociation;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.ParameterDefinitionImpl;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.AutoParameterType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Signature and data type markup between programs of different architectures. Ghidra's own
 * markup copies the source's types with their source layout (a 64-bit struct stays 64-bit in
 * the 32-bit program); here every type goes through {@link TypePorter} first, and the
 * destination keeps its calling convention. Must run inside a destination transaction.
 */
public final class CrossArchMarkup {

	private final TypePorter porter;
	private final Program src;
	private final Program dst;

	public CrossArchMarkup(Program src, Program dst) {
		this.src = src;
		this.dst = dst;
		this.porter = new TypePorter(src, dst, false);
	}

	public TypePorter porter() {
		return porter;
	}

	/**
	 * Replaces the destination function's signature with the source's, types ported.
	 * <p>
	 * Calling conventions mean different things on each architecture (x64 has one), so the
	 * destination keeps its own, with one exception: a member function. Its formal signature
	 * leaves 'this' out, and under the destination's guessed convention (32-bit analysis often
	 * says __fastcall for a method) the first real parameter would take the place of 'this'. A
	 * method becomes __thiscall, or __cdecl with an explicit 'this' when it is variadic, as
	 * MSVC compiles them.
	 * <p>
	 * Where the destination's convention has the callee pop its stack arguments (__thiscall,
	 * __stdcall), the ported parameters must take exactly the bytes its {@code ret} pops;
	 * otherwise the two builds differ in their parameters and nothing is applied.
	 *
	 * @throws IllegalStateException if the signature does not fit the destination function
	 */
	public void signature(VTAssociation a) {
		Function sf = src.getFunctionManager().getFunctionAt(a.getSourceAddress());
		Function df = dst.getFunctionManager().getFunctionAt(a.getDestinationAddress());
		if (sf == null || df == null) {
			throw new IllegalStateException("not a function match");
		}
		FunctionDefinitionDataType from = new FunctionDefinitionDataType(sf, true);
		FunctionDefinitionDataType to =
			new FunctionDefinitionDataType(df.getName(), dst.getDataTypeManager());
		to.setReturnType(porter.portType(from.getReturnType()));
		List<ParameterDefinition> params = new ArrayList<>();
		List<ParameterDefinition> formal = new ArrayList<>(List.of(from.getArguments()));
		DataType thisType = thisType(sf, formal);
		String convention = null; // null: the destination keeps its own
		if (thisType != null) {
			if (!from.hasVarArgs() && hasConvention(THISCALL)) {
				convention = THISCALL;
			}
			else {
				params.add(new ParameterDefinitionImpl("this", porter.portType(thisType), null));
				convention = hasConvention(CDECL) ? CDECL : null;
			}
		}
		for (ParameterDefinition p : formal) {
			params.add(new ParameterDefinitionImpl(p.getName(), porter.portType(p.getDataType()),
				p.getComment()));
		}
		to.setArguments(params.toArray(ParameterDefinition[]::new));
		to.setVarArgs(from.hasVarArgs());
		to.setNoReturn(from.hasNoReturn());
		if (convention != null) {
			try {
				to.setCallingConvention(convention);
			}
			catch (Exception e) {
				throw new IllegalStateException(e.getMessage(), e);
			}
		}
		checkStackArguments(df, convention != null ? convention : df.getCallingConventionName(),
			params);
		ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(df.getEntryPoint(), to,
			sf.getSignatureSource(), convention == null, false,
			DataTypeConflictHandler.DEFAULT_HANDLER, FunctionRenameOption.NO_CHANGE);
		if (!cmd.applyTo(dst, TaskMonitor.DUMMY)) {
			throw new IllegalStateException(cmd.getStatusMsg());
		}
	}

	private static final String THISCALL = "__thiscall";
	private static final String CDECL = "__cdecl";
	private static final String STDCALL = "__stdcall";

	private boolean hasConvention(String name) {
		return dst.getCompilerSpec().getCallingConvention(name) != null;
	}

	/**
	 * The type of the source function's 'this', or null for a function without one. An
	 * explicit 'this' (custom storage) is taken out of {@code formal}.
	 */
	private static DataType thisType(Function sf, List<ParameterDefinition> formal) {
		for (Parameter p : sf.getParameters()) {
			if (p.isAutoParameter() && p.getAutoParameterType() == AutoParameterType.THIS) {
				return p.getDataType();
			}
		}
		if (THISCALL.equals(sf.getCallingConventionName()) && !formal.isEmpty() &&
			"this".equals(formal.get(0).getName())) {
			return formal.remove(0).getDataType();
		}
		return null;
	}

	/**
	 * Fails when the destination pops a known number of argument bytes that the parameters do
	 * not take. Only for conventions where the callee pops its stack arguments.
	 */
	private static void checkStackArguments(Function df, String convention,
			List<ParameterDefinition> params) {
		if (!THISCALL.equals(convention) && !STDCALL.equals(convention)) {
			return;
		}
		int purge = df.getStackPurgeSize();
		if (purge == Function.UNKNOWN_STACK_DEPTH_CHANGE ||
			purge == Function.INVALID_STACK_DEPTH_CHANGE || purge < 0) {
			return;
		}
		int bytes = 0;
		for (ParameterDefinition p : params) {
			int len = p.getDataType().getLength();
			if (len <= 0) {
				return; // a size we cannot know: no check
			}
			bytes += (len + 3) & ~3; // each stack argument takes whole 4-byte slots
		}
		if (bytes != purge) {
			throw new IllegalStateException("the parameters do not fit: " + df.getName() +
				" pops " + purge + " bytes of stack arguments (" + convention + "), the " +
				params.size() + " ported parameters take " + bytes + ". The builds differ " +
				"here; the signature was not applied.");
		}
	}

	/**
	 * Applies the source data's type, ported. Returns false when there is nothing to apply: the
	 * source type is only undefined bytes, or the destination already has the ported type (an
	 * 8-byte pointer and a 4-byte pointer differ to Ghidra's markup, but not after porting).
	 * Data already defined at the destination address is replaced; other defined data in the way
	 * is not cleared, and the call fails.
	 */
	public boolean dataType(VTAssociation a) throws Exception {
		Data sd = src.getListing().getDataAt(a.getSourceAddress());
		if (sd == null) {
			throw new IllegalStateException("no data at the source address");
		}
		if (Undefined.isUndefined(sd.getDataType())) {
			return false; // undefinedN says nothing the destination does not already know
		}
		DataType t = porter.portType(sd.getDataType());
		Data existing = dst.getListing().getDataAt(a.getDestinationAddress());
		if (existing != null && existing.isDefined() && existing.getDataType().isEquivalent(t)) {
			return false;
		}
		DataUtilities.createData(dst, a.getDestinationAddress(), t, -1,
			existing != null && existing.isDefined()
					? ClearDataMode.CLEAR_SINGLE_DATA
					: ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
		return true;
	}
}
