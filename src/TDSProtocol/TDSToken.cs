using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;

namespace TDSProtocol
{
	public abstract class TDSToken
	{
		#region TdsVersion

		/// <summary>
		/// Flows the TdsVersion with the logical call context, exactly like the
		/// <c>CallContext.LogicalGetData</c>/<c>LogicalSetData</c> pair it replaces
		/// (System.Runtime.Remoting is not part of modern .NET).
		/// </summary>
		private static readonly AsyncLocal<uint> TdsVersionHolder = new AsyncLocal<uint>();

		/// <summary>
		/// TdsVersion for the current message processing.
		/// </summary>
		public static uint TdsVersion
		{
			get => TdsVersionHolder.Value;
			set => TdsVersionHolder.Value = value;
		}

		#endregion

		protected internal readonly TDSTokenStreamMessage Message;

		public int ReceivedOffset { get; private set; }

		public int ReceivedLength { get; private set; }

		protected TDSToken(TDSTokenStreamMessage message)
		{
			Message = message;
		}

		#region TokenId

		public abstract TDSTokenType TokenId { get; }

		#endregion

		#region WriteToBinaryWriter

		protected internal void WriteToBinaryWriter(BinaryWriter bw)
		{
			bw.Write((byte)TokenId);
			WriteBodyToBinaryWriter(bw);
		}

		protected abstract void WriteBodyToBinaryWriter(BinaryWriter bw);

		#endregion

		#region ReadFromBinaryReader

		protected abstract int ReadFromBinaryReader(BinaryReader br);

		protected internal static TDSToken ReadFromBinaryReader(TDSTokenStreamMessage? message, BinaryReader br, int initialOffset)
		{
			var tokenId = (TDSTokenType)br.ReadByte();
			try
			{
				var token = ConcreteTypeConstructors[tokenId](message);
				token.ReceivedOffset = initialOffset;
				token.ReceivedLength = 1 + token.ReadFromBinaryReader(br);
				return token;
			}
			catch (Exception ex)
			{
				throw new TDSInvalidMessageException($"Failed to initialize {tokenId} token",
				                                     message?.MessageType ?? unchecked ((TDSMessageType)(-1)),
				                                     message?.Payload,
				                                     ex);
			}
		}

		#endregion

		#region Implementation registry

		private static readonly Type[] ImplementationConstructorParameters =
			{typeof(TDSTokenStreamMessage)};

		private static Func<TDSTokenStreamMessage?, TDSToken> MakeConstructor(Type t)
		{
			// Get the constructor that takes the owning message
			var ci = t.GetConstructor(
				         BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance,
				         null,
				         ImplementationConstructorParameters,
				         null) ??
			         throw new InvalidOperationException(
				         $"Unable to find constructor from TDSTokenStreamMessage for type {t.FullName}");

			// NOTE: this used to be a Reflection.Emit DynamicMethod; plain ConstructorInfo.Invoke is both
			// portable and plenty fast for the one call per token we make while parsing a message.
			return message => (TDSToken)ci.Invoke(new object?[] {message});
		}

		private static readonly Dictionary<TDSTokenType, Func<TDSTokenStreamMessage?, TDSToken>>
			ConcreteTypeConstructors =
				(
					from cls in Assembly.GetExecutingAssembly().GetTypes()
					where !cls.IsAbstract && typeof(TDSToken).IsAssignableFrom(cls)
					select cls
				)
				// A throwaway instance is only asked for its TokenId, which never touches Message,
				// so the null is safe here even though real tokens always belong to a message.
				.ToDictionary(t => MakeConstructor(t)(null).TokenId, MakeConstructor);

		#endregion
	}
}
