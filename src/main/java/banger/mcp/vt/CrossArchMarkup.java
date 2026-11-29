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
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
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

	/** Replaces the destination function's signature with the source's, types ported. */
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
		for (ParameterDefinition p : from.getArguments()) {
			params.add(new ParameterDefinitionImpl(p.getName(), porter.portType(p.getDataType()),
				p.getComment()));
		}
		to.setArguments(params.toArray(ParameterDefinition[]::new));
		to.setVarArgs(from.hasVarArgs());
		to.setNoReturn(from.hasNoReturn());
		ApplyFunctionSignatureCmd cmd = new ApplyFunctionSignatureCmd(df.getEntryPoint(), to,
			sf.getSignatureSource(), true, false, DataTypeConflictHandler.DEFAULT_HANDLER,
			FunctionRenameOption.NO_CHANGE);
		if (!cmd.applyTo(dst, TaskMonitor.DUMMY)) {
			throw new IllegalStateException(cmd.getStatusMsg());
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
